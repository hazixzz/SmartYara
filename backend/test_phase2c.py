"""Phase 2C tests: string classification, threat-intel verdicts and cache,
strength tiers, tier-based conditions, evidence-based ATT&CK, file-type
targeting, benign scanning with tightening, and the intel API.
Run from backend/: python test_phase2c.py  (also works with pytest).
All threat-intel HTTP is mocked; the STIX bundle and benign folder are tiny
fakes made here."""
import asyncio, json, os, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"),
    "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-phase2c-tests-only-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "true", "ABUSECH_AUTH_KEY": "test-abusech-key",
    "OTX_API_KEY": "", "VT_API_KEY": "", "TI_SYNC_BUDGET": "5",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "INTEL_REFRESH_RATE_LIMIT": "1000/minute",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import httpx, yara
import main, rule_builder as rb
from intel import attack, classify, ti, filetype
from intel.analyze import analyze_rule, resolve_family
from validation.benign_scan import BenignCorpus
from validation import sample_scan
from fastapi.testclient import TestClient

def run(coro):
    return asyncio.run(coro)

# ── a fake abuse.ch API (httpx.MockTransport) ────────────────────────────────
TI_DB = {   # value -> ThreatFox family
    "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion": "LockBit",
    "evil-other-family.top": "Emotet",
}
MB_DB = {"d968a1fb4de606ef1126b5f226cbac768a6d4271e12ffab9eb91f54ea987ed94": "LockBit"}
CALLS = []
TI_DOWN = {"on": False}

def fake_abusech(request: httpx.Request) -> httpx.Response:
    CALLS.append(str(request.url))
    if TI_DOWN["on"]:
        raise httpx.ConnectError("provider down", request=request)
    assert request.headers.get("Auth-Key") == "test-abusech-key"
    host = request.url.host
    if host == "threatfox-api.abuse.ch":
        body = json.loads(request.content)
        term = body.get("search_term") or body.get("hash")
        fam = TI_DB.get(term) or MB_DB.get(term)
        if not fam:
            return httpx.Response(200, json={"query_status": "no_result"})
        return httpx.Response(200, json={"query_status": "ok", "data": [
            {"id": "1234", "ioc": term, "threat_type": "payload_delivery",
             "malware_printable": fam}]})
    if host == "urlhaus-api.abuse.ch":
        return httpx.Response(200, json={"query_status": "no_results"})
    if host == "mb-api.abuse.ch":
        form = dict(x.split("=") for x in request.content.decode().split("&"))
        fam = MB_DB.get(form.get("hash"))
        if not fam:
            return httpx.Response(200, json={"query_status": "hash_not_found"})
        return httpx.Response(200, json={"query_status": "ok", "data": [
            {"sha256_hash": form["hash"], "signature": fam, "tags": ["exe"]}]})
    return httpx.Response(404)

_RealClient = httpx.AsyncClient

class MockedClient(_RealClient):
    def __init__(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(fake_abusech)
        super().__init__(*a, **kw)

ti.httpx.AsyncClient = MockedClient   # only the TI module's HTTP is mocked

def cfg(**kw):
    base = dict(enabled=True, abusech_key="test-abusech-key", db_path=os.path.join(TMP, "ti.db"))
    base.update(kw)
    return ti.TIConfig(**base)

# ── Part 1a: classification ──────────────────────────────────────────────────
def test_string_classification():
    cases = {
        "d968a1fb4de606ef1126b5f226cbac768a6d4271e12ffab9eb91f54ea987ed94": "hash",
        "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion": "domain",
        "https://bigblog.at": "url", "203.0.113.91:8080": "ip",
        "Restore-My-Files.txt": "file_name", r"C:\Users\Public\svchost32.exe": "file_path",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater": "registry_key",
        r"Global\RMgr_7f3a91c2": "mutex",
        "All your files have been encrypted by LockByte.": "ransom_note_text",
        "vssadmin delete shadows /all /quiet": "command_line",
        "CreateRemoteThread": "api_name", "hello world": "generic_text",
        "restore-files@protonmail.example": "email",
    }
    cases.update({   # extensions that are also TLDs
        "example.com": "domain", "update.microsoft-cdn.com": "domain", "command.com": "file_name",
        "cdn.evil.zip": "domain", "payload.zip": "file_name", "loader.py": "file_name",
    })
    for value, kind in cases.items():
        assert classify.classify_string(value) == kind, (value, classify.classify_string(value))

# ── Part 1b/c: threat-intel verdicts and cache ───────────────────────────────
ONION = "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion"
SHA = "d968a1fb4de606ef1126b5f226cbac768a6d4271e12ffab9eb91f54ea987ed94"

def test_ti_verdicts_for_each_case():
    TI_DOWN["on"] = False
    out = run(ti.lookup_strings([ONION, SHA, "evil-other-family.top", "clean-unknown.top",
                                 "CreateRemoteThread"], cfg(), target_family="LockBit 2.0"))
    assert out[ONION]["verdict"] == "verified_family"
    src = out[ONION]["sources"][0]
    assert src["provider"] == "threatfox" and src["reference"] == "https://threatfox.abuse.ch/ioc/1234/"
    assert out[SHA]["verdict"] == "verified_family"
    assert {s["provider"] for s in out[SHA]["sources"]} == {"threatfox", "malwarebazaar"}
    assert any("bazaar.abuse.ch/sample/" in s["reference"] for s in out[SHA]["sources"])
    assert out["evil-other-family.top"]["verdict"] == "verified_other_family"
    assert "Emotet" in out["evil-other-family.top"]["notes"][-1]
    assert out["clean-unknown.top"]["verdict"] == "unknown"
    assert out["clean-unknown.top"]["checked"] is True
    assert out["CreateRemoteThread"]["verdict"] == "not_applicable"
    # without a target family, a hit is malicious but unattributed
    alone = run(ti.lookup_strings(["evil-other-family.top"], cfg(db_path=None)))
    assert alone["evil-other-family.top"]["verdict"] == "malicious_unattributed"

def test_ti_provider_down_and_no_key():
    TI_DOWN["on"] = True
    try:
        out = run(ti.lookup_strings(["down-test.top"], cfg(db_path=None), target_family="X"))
    finally:
        TI_DOWN["on"] = False
    v = out["down-test.top"]
    assert v["verdict"] == "unknown" and v["checked"] is False
    assert any("failed" in n for n in v["notes"])
    out = run(ti.lookup_strings(["nokey.top"], cfg(abusech_key="", db_path=None)))
    v = out["nokey.top"]
    assert v["verdict"] == "unknown" and v["checked"] is False
    assert any("no ABUSECH_AUTH_KEY" in n for n in v["notes"])
    off = run(ti.lookup_strings(["off.top"], cfg(enabled=False)))
    assert "turned off on this server" in off["off.top"]["notes"][0]

def _otx_and_errors(request: httpx.Request) -> httpx.Response:
    """OTX answers like the real API; abuse.ch rejects the key or rate-limits."""
    CALLS.append(str(request.url))
    host, path = request.url.host, request.url.path
    if host == "otx.alienvault.com":
        if "example.com" in path or "telegram.org" in path:   # real OTX: whitelisted
            return httpx.Response(200, json={
                "validation": [{"source": "whitelist", "name": "Whitelisted domain",
                                "message": "Whitelisted domain example.com"}],
                "false_positive": [], "pulse_info": {"count": 50, "pulses": [
                    {"malware_families": [{"display_name": "njRAT"}]}]}})
        if "bad-c2.top" in path:
            return httpx.Response(200, json={"validation": [], "false_positive": [],
                                             "pulse_info": {"count": 1, "pulses": [
                                                 {"malware_families": [{"display_name": "AsyncRAT"}]}]}})
        return httpx.Response(200, json={"validation": [], "pulse_info": {"count": 0, "pulses": []}})
    if host == "mb-api.abuse.ch":      # bad key: HTTP 403 + unknown_auth_key
        return httpx.Response(403, json={"query_status": "unknown_auth_key"})
    if host == "threatfox-api.abuse.ch":
        return httpx.Response(429, text="slow down")
    if b"api.telegram.org" in request.content:   # real URLhaus: abused service
        return httpx.Response(200, json={"query_status": "ok", "urlhaus_reference":
                                         "https://urlhaus.abuse.ch/host/api.telegram.org/",
                                         "urls": [{"tags": ["bio0king", "htlfeb24", "stealer"]}],
                                         "payloads": [{"signature": "AgentTesla"}]})
    if b"campaign-host.top" in request.content:   # host lookup: campaign tags only
        return httpx.Response(200, json={"query_status": "ok", "urls": [
            {"tags": ["nigalulli", "bookingpdf"]}], "payloads": [{"signature": "RedLineStealer"}]})
    if b"example.com" in request.content:   # real URLhaus: honeypot downloads
        return httpx.Response(200, json={"query_status": "ok", "urlhaus_reference":
                                         "https://urlhaus.abuse.ch/host/example.com/",
                                         "urls": [{"tags": ["automated", "cowrie", "honeypot"]}]})
    return httpx.Response(200, json={"query_status": "illegal_host"})   # URLhaus

def test_otx_whitelist_and_rejected_keys_are_not_cached():
    c = cfg(otx_key="test-otx-key", db_path=os.path.join(TMP, "otx_test.db"))
    ti.httpx.AsyncClient = type("C", (_RealClient,), {"__init__": lambda self, *a, **kw:
        _RealClient.__init__(self, *a, **{**kw, "transport": httpx.MockTransport(_otx_and_errors)})})
    try:
        out = run(ti.lookup_strings(["example.com", "bad-c2.top", SHA], c, target_family="AsyncRAT"))
        # whitelisted by OTX: not malicious, and the string can only be weak
        assert out["example.com"]["verdict"] == "known_benign", out["example.com"]
        assert classify.tier_for("example.com", "domain", ti_verdict="known_benign")[0] == "weak"
        assert out["bad-c2.top"]["verdict"] == "verified_family"
        assert out["bad-c2.top"]["sources"][0]["provider"] == "otx"
        # rejected key / rate limit / odd status: errors, with the reason, not cached
        notes = " ".join(out[SHA]["notes"])
        assert "rejected the API key (HTTP 403)" in notes and "HTTP 429" in notes, notes
        assert out[SHA]["verdict"] == "unknown"
        import sqlite3
        cached = {r[0] for r in sqlite3.connect(c.db_path).execute(
            "SELECT provider FROM ti_cache WHERE indicator=?", (SHA,))}
        assert cached == {"otx"}, cached   # only OTX's real answer is cached
        hosts = run(ti.lookup_strings(["host-test.top"], c, use_cache=False))
        assert "urlhaus answered 'illegal_host'" in " ".join(hosts["host-test.top"]["notes"])
        # an abused legitimate service: whitelisted wins, families only in a note,
        # and it is not family evidence
        tg = run(ti.lookup_strings(["api.telegram.org", "campaign-host.top"], c,
                                   target_family="Infostealer", use_cache=False))
        assert tg["api.telegram.org"]["verdict"] == "known_benign", tg["api.telegram.org"]
        assert "AgentTesla" in " ".join(tg["api.telegram.org"]["notes"])
        fam = resolve_family("Infostealer", [], {"api.telegram.org": tg["api.telegram.org"]})
        assert all(e["source"] == "llm" for e in fam["evidence"]), fam
        # a host lookup keeps payload families, not campaign tags
        assert tg["campaign-host.top"]["families"] == ["RedLineStealer"], tg["campaign-host.top"]
        # "Infostealer" is a category: no family, no self-conflict
        assert fam["name"] is None and fam["conflict"] is None, fam
        named = resolve_family("Infostealer", [], {"x.top": {"verdict": "malicious_unattributed",
            "sources": [{"provider": "threatfox", "families": ["RedLineStealer"], "reference": ""}]}})
        assert named["name"] == "RedLineStealer" and named["conflict"] is None, named
    finally:
        ti.httpx.AsyncClient = MockedClient

def test_ti_results_are_cached():
    c = cfg(db_path=os.path.join(TMP, "cache_test.db"))
    run(ti.lookup_strings([ONION], c, target_family="LockBit"))
    before = len(CALLS)
    again = run(ti.lookup_strings([ONION], c, target_family="LockBit"))
    assert len(CALLS) == before, "cached lookup called the provider again"
    assert again[ONION]["verdict"] == "verified_family"
    assert all(s["cached"] for s in again[ONION]["sources"])
    only = run(ti.lookup_strings(["never-looked-up.top"], c, cache_only=True))
    assert len(CALLS) == before and only["never-looked-up.top"]["checked"] is False

def test_family_resolution_and_conflict():
    verdicts = {ONION: {"sources": [{"provider": "threatfox", "families": ["LockBit"],
                                     "reference": "r"}]},
                "x.top": {"sources": [{"provider": "otx", "families": ["Conti"],
                                       "reference": "r2"}]}}
    f = resolve_family("LockBit 2.0", [], verdicts)
    assert f["name"] == "LockBit 2.0" and "Conti" in f["conflict"]
    f = resolve_family(None, [], {ONION: verdicts[ONION]})
    assert f["name"] == "LockBit" and f["conflict"] is None
    assert ti.same_family("win.lockbit", "LockBit 2.0") and not ti.same_family("Conti", "LockBit")

# ── Part 2: tiers, benign commonality, conditions ────────────────────────────
def test_tiers_from_kind_ti_and_benign_hits():
    t = classify.tier_for
    assert t("Restore-My-Files.txt", "file_name")[0] == "strong"
    assert t("Restore-My-Files.txt", "file_name", benign_hits=1)[0] == "medium"
    assert t("Restore-My-Files.txt", "file_name", benign_hits=2)[0] == "weak"
    assert t(ONION, "domain")[0] == "medium"
    assert t(ONION, "domain", ti_verdict="verified_family")[0] == "strong"
    assert t("x.top", "domain", ti_verdict="verified_other_family")[0] == "medium"
    assert t("CreateRemoteThread", "api_name")[0] == "weak"
    assert t("vssadmin delete shadows /all /quiet", "command_line")[0] == "weak"
    assert t("svchost.exe", "file_name")[0] == "weak"

def write_benign(name, data: bytes):
    with open(os.path.join(BENIGN_DIR, name), "wb") as f:
        f.write(data)

for i in range(20):    # 20 clean files; two contain "commonstring"
    write_benign(f"clean{i}.bin", b"MZ clean file %d " % i + (b"commonstring" if i < 2 else b""))
write_benign("clean_wide.bin", "widestring-in-utf16".encode("utf-16-le"))

def test_benign_string_hits_and_cache():
    corpus = BenignCorpus(BENIGN_DIR, os.path.join(TMP, "benign_cache.db"))
    hits = corpus.string_hits(["commonstring", "widestring-in-utf16", "nowhere-xyz"])
    assert hits == {"commonstring": 2, "widestring-in-utf16": 1, "nowhere-xyz": 0}
    os.rename(os.path.join(BENIGN_DIR, "clean0.bin"), os.path.join(TMP, "moved.bin"))
    try:
        assert corpus.string_hits(["commonstring"])["commonstring"] == 2   # from the cache
    finally:
        os.rename(os.path.join(TMP, "moved.bin"), os.path.join(BENIGN_DIR, "clean0.bin"))

LOCKBIT_TEXT = ("File type : PE32 executable (GUI) Intel 80386\n"
                "vssadmin delete shadows /all /quiet\nwmic shadowcopy delete\n"
                "bcdedit /set {default} recoveryenabled no\n"
                "Restore-My-Files.txt LockBit_Ransomware.hta\n" + ONION + "\n"
                "lockbitsup4yezcd5enk5unncx3zcy7kw6wllyqmiyhvanjj352jayid.onion\n"
                "All your important files are stolen and encrypted!\n"
                "commonstring CreateRemoteThread CryptEncrypt\n")

def spec(values, n=2, **extra):
    s = {"rule_name": "LockBit_Test", "description": "test", "threat_level": "high",
         "tags": [], "rationale": "test", "condition": {"type": "n_of", "n": n},
         "strings": [{"id": f"x{i}", "kind": "text", "value": v} for i, v in enumerate(values)]}
    s.update(extra)
    return s

def assess_with(hits=None, files=20, verdicts=None):
    hits, verdicts = hits or {}, verdicts or {}
    def assess(strings):
        return [{"kind": classify.classify_string(s["value"]), "ti": verdicts.get(s["value"]),
                 "benign_hits": hits.get(s["value"], 0), "files": files} for s in strings]
    return assess

def tiered(values, artifact=LOCKBIT_TEXT, **kw):
    return rb.build_rule(spec(values, **{k: v for k, v in kw.items() if k in ("n",)}),
                         [], artifact, fallback_name="t.txt", policy="tiered",
                         assess=kw.get("assess") or assess_with(),
                         map_mitre=lambda s, f: attack.mitre_mapping(s, family=f,
                                                                     index=FAKE_INDEX),
                         exclude_values=kw.get("exclude", ()),
                         require_more=kw.get("require_more", False))

def test_high_commonality_strings_are_dropped():
    out = tiered(["Restore-My-Files.txt", "commonstring", "LockBit_Ransomware.hta"],
                 assess=assess_with(hits={"commonstring": 2}))
    assert "commonstring" not in out["rule_text"]          # 2/20 = 10% >= 5%
    assert any("commonstring" in n and "clean files" in n for n in out["notes"])

def test_weak_only_two_of_them_is_rebuilt():
    # the model asks for "2 of them"; two of the strings are just weak commands
    out = tiered(["vssadmin delete shadows /all /quiet", "wmic shadowcopy delete",
                  "Restore-My-Files.txt"], n=2)
    rule = out["rule_text"]
    assert "$s_strong_1 and 2 of them" in rule, rule
    ids = [s["id"] for s in out["strings"]]
    weak = [s["id"] for s in out["strings"] if s["tier"] == "weak"]
    cond = out["blocks"][0]["condition"]
    assert not rb.fires_with_only(cond, ids, weak)       # weak strings can't fire it alone
    assert rb.fires_with_only("2 of them", ids, weak)      # what the model asked for could
    yara.compile(source=rule)

def test_strong_plus_n_and_low_confidence():
    out = tiered(["Restore-My-Files.txt", "LockBit_Ransomware.hta",
                  "vssadmin delete shadows /all /quiet", "CreateRemoteThread", "CryptEncrypt"],
                 n=4)
    # Phase 3A: confidence is calibrated by code and never "high" before a SIEM-lab test
    assert out["confidence"] == "medium"
    assert "1 of ($s_strong_*) and 3 of them" in out["rule_text"]   # 4 capped to ceil(0.6*5)
    low = tiered(["vssadmin delete shadows /all /quiet", "wmic shadowcopy delete",
                  "CreateRemoteThread", "CryptEncrypt"],
                 artifact="vssadmin wmic CreateRemoteThread CryptEncrypt "
                          "vssadmin delete shadows /all /quiet wmic shadowcopy delete")
    assert low["confidence"] == "low" and low["fp_risk"] == "high"
    assert "Low: static validation failed (only weak strings)" in low["rationale"]
    # Phase 3A weak cap: at most strong+medium + 2 = 2 weak strings, and the
    # weak-only rule then needs all of them (never "2 of 4" on weak only)
    assert low["rule_text"].count("$s_weak_") == 2
    assert "(all of them)" in low["rule_text"]

def test_fp_risk_in_meta_and_result():
    out = tiered(["Restore-My-Files.txt", "LockBit_Ransomware.hta", ONION])
    assert out["fp_risk"] in ("low", "medium") and 'fp_risk = "' in out["rule_text"]
    assert out["fp_risk_reason"]

# ── Part 3: ATT&CK ───────────────────────────────────────────────────────────
def _technique(tid, name, tactic, revoked=False, deprecated=False):
    return {"type": "attack-pattern", "id": f"attack-pattern--{tid}", "name": name,
            "revoked": revoked, "x_mitre_deprecated": deprecated,
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic}],
            "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                     "url": f"https://attack.mitre.org/techniques/{tid}"}]}

FAKE_BUNDLE = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "x_mitre_version": "test"},
    _technique("T1490", "Inhibit System Recovery", "impact"),
    _technique("T1486", "Data Encrypted for Impact", "impact"),
    _technique("T1059", "Command and Scripting Interpreter", "execution"),
    _technique("T1055", "Process Injection", "defense-evasion", revoked=True),
    {"type": "malware", "id": "malware--lb2", "name": "LockBit 2.0",
     "x_mitre_aliases": ["LockBit 2.0"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "S1199"}]},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "malware--lb2",
     "target_ref": "attack-pattern--T1486"},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "malware--lb2",
     "target_ref": "attack-pattern--T1059"},
]}
FAKE_INDEX = attack.build_index(FAKE_BUNDLE)

def test_mitre_evidence_validation_and_family_profile():
    strings = [{"id": "s_weak_1", "value": "vssadmin delete shadows /all /quiet",
                "kind": "command_line"},
               {"id": "s_weak_2", "value": "CreateRemoteThread", "kind": "api_name"},
               {"id": "s_strong_1", "value": "Restore-My-Files.txt", "kind": "file_name"}]
    m = attack.mitre_mapping(strings, family="LockBit 2.0", index=FAKE_INDEX)
    ids = [t["id"] for t in m["techniques"]]
    # T1490 has evidence; T1055 (CreateRemoteThread) is revoked in this bundle -> dropped
    assert ids == ["T1490"], ids
    assert any("T1055" in n and "revoked" in n for n in m["notes"])
    t = m["techniques"][0]
    assert t["evidence"][0]["value"].startswith("vssadmin") and t["reason"]
    assert t["tactics"] == ["impact"] and t["in_family_profile"] is False
    # ATT&CK lists T1486 and T1059 for LockBit 2.0, but they are NOT added
    assert "T1486" not in ids and "T1059" not in ids
    assert m["family_software"]["id"] == "S1199"
    # with a ransom-note string, T1486 has evidence and is in the family profile
    m2 = attack.mitre_mapping(strings + [{"id": "s_strong_2", "kind": "ransom_note_text",
                                          "value": "All your files are encrypted"}],
                              family="LockBit 2.0", index=FAKE_INDEX)
    t1486 = [t for t in m2["techniques"] if t["id"] == "T1486"][0]
    assert t1486["in_family_profile"] is True and t1486["evidence"][0]["string_id"] == "s_strong_2"

def test_unknown_technique_ids_are_dropped():
    kept, notes = attack.validate([{"id": "T9999", "name": "x", "evidence": [], "reason": ""}],
                                  FAKE_INDEX)
    assert kept == [] and "T9999" in notes[0]

# ── Part 4: file types ───────────────────────────────────────────────────────
def test_file_type_detection_and_conditions_compile():
    pe = filetype.detect_target_type(
        [{"value": "CreateRemoteThread", "kind": "api_name"},
         {"value": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x", "kind": "registry_key"}],
        "File type: PE32 executable")
    assert pe["type"] == "windows_pe"
    elf = filetype.detect_target_type(
        [{"value": "/vmfs/volumes/", "kind": "file_path"},
         {"value": "esxcli vm process kill", "kind": "command_line"}], "ELF 64-bit LSB")
    assert elf["type"] == "linux_elf"
    note = filetype.detect_target_type(
        [{"value": "All your files have been encrypted, pay bitcoin", "kind": "ransom_note_text"}],
        "ransom note")
    assert note["type"] == "ransom_note" and not note["split"]
    for t in ("windows_pe", "linux_elf", "ransom_note", "script"):
        g = filetype.guard_for(t)
        yara.compile(source=f'rule t {{ strings: $a = "x" condition: {g} and $a }}')
    assert filetype.guard_in_condition(filetype.guard_for("linux_elf")) == "linux_elf"

def test_binary_plus_ransom_note_gives_two_rules():
    out = tiered(["Restore-My-Files.txt", "LockBit_Ransomware.hta",
                  "vssadmin delete shadows /all /quiet", "wmic shadowcopy delete",
                  ONION, "All your important files are stolen and encrypted!"])
    assert out["target_type"] == "windows_pe + ransom_note", out["target_type"]
    rules = yara.compile(source=out["rule_text"])
    names = [b["name"] for b in out["blocks"]]
    assert names[1] == names[0] + "_RansomNote"
    assert "uint16(0) == 0x5A4D" in out["blocks"][0]["condition"]
    assert out["blocks"][1]["condition"].startswith("filesize < 200KB")
    # the note rule matches a ransom note, the binary rule doesn't
    note_file = ("All your important files are stolen and encrypted!\n" + ONION).encode()
    assert [m.rule for m in rules.match(data=note_file)] == [names[1]]

# ── Part 5 + 6: generation with benign hits, tightening, API ─────────────────
client = TestClient(main.app)
main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)

def login(name):
    client.post("/auth/register", json={"username": name, "password": "Test-Passw0rd-2026"})
    r = client.post("/auth/login", data={"username": name, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A, B = login("analyst_a"), login("analyst_b")

class FakeOllama:
    def __init__(self, reply):
        self.reply = reply
    async def __call__(self, model, system, prompt, schema=None):
        return json.dumps(self.reply), ""

TIGHTEN_TEXT = ("File type : PE32 executable\nalpha-c2-domain.top beta-c2-domain.top "
                "gamma-c2-domain.top CreateRemoteThread\n")

def upload_with(reply, text, name="t.txt", headers=A):
    original = main._call_ollama
    main._call_ollama = FakeOllama(reply)
    try:
        return client.post("/artifacts/upload", headers=headers,
                           files={"file": (name, text.encode())}).json()
    finally:
        main._call_ollama = original

def fake_pe(body: bytes) -> bytes:
    """Just enough PE header for the rule's file-type check: "MZ", the PE
    header offset at 0x3C, and "PE\\0\\0" there."""
    header = bytearray(b"MZ" + b"\0" * 0x3E)
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    return bytes(header) + b"PE\0\0" + body

def test_benign_hit_triggers_one_tightening():
    # a clean (PE) file that contains the medium strings (all three domains: the
    # rule keeps at most 2 of one kind, whichever two it picks are in the file)
    write_benign("clean_with_domains.bin", fake_pe(b" alpha-c2-domain.top beta-c2-domain.top "
                                                   b"gamma-c2-domain.top"))
    main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)
    saved = main.BENIGN_DROP_THRESHOLD
    main.BENIGN_DROP_THRESHOLD = 1.0      # keep them, so the scan has something to catch
    try:
        up = upload_with(spec(["alpha-c2-domain.top", "beta-c2-domain.top",
                               "gamma-c2-domain.top", "CreateRemoteThread"], n=2,
                              target_family="TestFam"), TIGHTEN_TEXT)
    finally:
        main.BENIGN_DROP_THRESHOLD = saved
        os.remove(os.path.join(BENIGN_DIR, "clean_with_domains.bin"))
        main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)
    assert up["generated_by"].startswith("ollama:"), up
    intel = client.get(f"/rules/{up['rule_id']}/intel", headers=A).json()
    t = intel["benign_scan"]["tightening"]
    assert t and t["first_scan_hits"][0]["file"] == "clean_with_domains.bin"
    assert t["after_hits"] == [] and "removed 2" in t["action"]
    assert "alpha-c2-domain" not in up["yara_rule"]

def test_intel_api_ownership_audit_and_refresh():
    up = upload_with(spec([ONION, "Restore-My-Files.txt", "LockBit_Ransomware.hta",
                           "vssadmin delete shadows /all /quiet"], target_family="LockBit 2.0"),
                     LOCKBIT_TEXT, name="lockbit.txt")
    rid = up["rule_id"]
    intel = client.get(f"/rules/{rid}/intel", headers=A).json()
    assert intel["target_family"]["name"] == "LockBit 2.0"
    assert intel["fp_risk"] in ("low", "medium", "high") and intel["fp_risk_reason"]
    assert intel["target_type"].startswith("windows_pe")
    by_value = {s["value"]: s for s in intel["strings"]}
    assert by_value[ONION]["ti"]["verdict"] == "verified_family"      # mocked ThreatFox
    assert by_value[ONION]["tier"] == "strong"
    assert by_value["vssadmin delete shadows /all /quiet"]["tier"] == "weak"
    assert by_value["vssadmin delete shadows /all /quiet"]["ti"]["verdict"] == "not_applicable"
    assert any(t["id"] == "T1490" for t in intel["mitre"])
    assert intel["ti_providers"]["threatfox"] == "ready"
    assert intel["ti_providers"]["virustotal"].startswith("off")
    # other users get 404 on both endpoints
    assert client.get(f"/rules/{rid}/intel", headers=B).status_code == 404
    assert client.post(f"/rules/{rid}/intel/refresh", headers=B).status_code == 404
    # refresh ignores the cache and is audited
    before = len(CALLS)
    r = client.post(f"/rules/{rid}/intel/refresh", headers=A)
    assert r.status_code == 200 and len(CALLS) > before
    conn = main.get_db()
    row = conn.execute("SELECT username, details FROM audit_logs WHERE action='intel_refresh' "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    assert row["username"] == "analyst_a" and '"target_family": "LockBit 2.0"' in row["details"]

def test_analyst_edit_reruns_the_analysis():
    up = upload_with(spec(["Restore-My-Files.txt", "LockBit_Ransomware.hta", ONION],
                          target_family="LockBit 2.0"), LOCKBIT_TEXT, name="edit.txt")
    rid = up["rule_id"]
    weak_only = ('rule Weak_Only {\n strings:\n  $a = "vssadmin delete shadows /all /quiet"\n'
                 '  $b = "CreateRemoteThread"\n condition:\n  any of them\n}')
    before = len(CALLS)
    r = client.put(f"/rules/{rid}", headers=A, json={"rule_text": weak_only})
    assert r.status_code == 200
    assert len(CALLS) == before            # edits use the TI cache only
    intel = client.get(f"/rules/{rid}/intel", headers=A).json()
    assert intel["fp_risk"] == "high" and intel["confidence"] == "low"
    assert {s["tier"] for s in intel["strings"]} == {"weak"}

def test_analyze_rule_on_any_text():
    rule = ('rule R { strings: $a = "Restore-My-Files.txt" $b = "CreateRemoteThread" '
            'condition: uint16(0) == 0x5A4D and all of them }')
    intel = run(analyze_rule(rule, artifact_text="", ti_mode="off",
                             corpus=BenignCorpus(BENIGN_DIR), attack_index=FAKE_INDEX))
    # Phase 3A: never "high" without a SIEM-lab test
    assert intel["target_type"] == "windows_pe" and intel["confidence"] == "medium"
    assert intel["benign_scan"]["files_scanned"] >= 20 and intel["benign_scan"]["hits"] == []

def test_sample_scan_interface():
    folder = os.path.join(TMP, "samples")
    os.makedirs(folder)
    with open(os.path.join(folder, "lb1.bin"), "wb") as f:
        f.write(b"MZ Restore-My-Files.txt")
    with open(os.path.join(folder, "other.bin"), "wb") as f:
        f.write(b"MZ nothing")
    with open(os.path.join(folder, "manifest.json"), "w") as f:
        json.dump({"files": [{"name": "lb1.bin", "family": "LockBit"},
                             {"name": "other.bin", "family": "Conti"}]}, f)
    r = sample_scan.scan_samples('rule r { strings: $a = "Restore-My-Files" condition: $a }',
                                 folder, target_family="LockBit 2.0")
    assert r["detected"] == ["lb1.bin"] and r["target_family_recall"] == 1.0
    assert r["by_family"]["Conti"] == {"total": 1, "detected": 0}

if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"ok    {name}")
        except Exception as e:
            failed += 1
            print(f"FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
