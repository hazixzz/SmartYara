"""Phase 2D tests: the NLP stage (local spaCy pipeline merged with regex).
Run from backend/: python test_phase2d.py. Needs spaCy and en_core_web_sm
installed (requirements.txt); Google is never called (httpx is faked)."""
import asyncio, json, os, sqlite3, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-phase2d-tests-0123456789abcdef",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "LAB_ENABLED": "false",
})
os.environ.pop("NLP_MODE", None)
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import httpx
import main
import nlp
import rule_builder as rb
from intel import attack, classify
from intel.candidates import extract_candidates
from nlp import context, gcp, pipeline
from nlp.patterns import find_iocs, refang
from validation.benign_scan import BenignCorpus
from fastapi.testclient import TestClient

attack._index_cache[attack.INDEX_PATH] = {"attack_version": "test", "software": {},
                                          "techniques": {}}
with open(os.path.join(BENIGN_DIR, "clean0.dll"), "wb") as f:
    f.write(b"MZ" + b"\0" * 100 + b"harmless text")
main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)

def types_values(indicators):
    return {(i["type"], i["value"]) for i in indicators}

def found(text, itype):
    return [i["value"] for i in find_iocs(text) if i["type"] == itype]

# ── refanging ────────────────────────────────────────────────────────────────
def test_refang_every_defanged_form():
    cases = {
        "hxxp://evil.com/a": "http://evil.com/a",
        "hXXps://evil.com": "https://evil.com",
        "fxp://files.evil.com": "ftp://files.evil.com",
        "http[:]//evil.com": "http://evil.com",
        "http[://]evil.com": "http://evil.com",
        "evil[.]com": "evil.com",
        "evil(.)com": "evil.com",
        "evil{.}com": "evil.com",
        "evil[dot]com": "evil.com",
        "evil(dot)com": "evil.com",
        "evil [.] com": "evil.com",
        "1[.]2[.]3[.]4": "1.2.3.4",
        "user[@]evil.com": "user@evil.com",
        "user(at)evil.com": "user@evil.com",
    }
    for raw, want in cases.items():
        assert refang(raw) == want, (raw, refang(raw))

def test_defanged_iocs_are_found_refanged():
    text = ("beacons to hxxps://update-check[.]top/gate.php, 185[.]220[.]101[.]4 and "
            "backup(dot)evil-cdn[.]ru; mail recover[@]protonmail[.]com; "
            "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd[.]onion")
    iocs = {(i["type"], i["value"]): i["defanged"] for i in find_iocs(text)}
    for key in [("url", "https://update-check.top/gate.php"), ("ip_address", "185.220.101.4"),
                ("domain", "backup.evil-cdn.ru"), ("email", "recover@protonmail.com"),
                ("domain", "update-check.top"),
                ("onion", "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion")]:
        assert iocs.get(key) is True, key
    assert ("ip_address", "185.220.101.4") not in types_values(nlp.regex_extractor.extract(text))

# ── each entity type ─────────────────────────────────────────────────────────
def test_each_indicator_type():
    text = r"""C2 at 45.77.10.3 and fe80::1ff:fe23:4567:890a, http://evil.com/x.php, evil.com.
Hashes: d41d8cd98f00b204e9800998ecf8427e da39a3ee5e6b4b0d3255bfef95601890afd80709
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.
It drops C:\ProgramData\zx\zxsvc.exe and %APPDATA%\zx\cfg.dat and /tmp/.x/kworkerd,
writes HKLM\Software\Microsoft\Windows\CurrentVersion\Run\zx, creates mutex "ZxMtx_1"
and Global\ZxMutex_9917, CLSID {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}, exploits
CVE-2021-44228 (T1190, T1055.001), calls VirtualAllocEx and CreateRemoteThread and runs
vssadmin delete shadows /all /quiet
"""
    tv = types_values(find_iocs(text))
    want = [("ip_address", "45.77.10.3"), ("ipv6", "fe80::1ff:fe23:4567:890a"),
            ("url", "http://evil.com/x.php"), ("domain", "evil.com"),
            ("hash", "d41d8cd98f00b204e9800998ecf8427e"),
            ("hash", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("file_path", r"C:\ProgramData\zx\zxsvc.exe"), ("file", "zxsvc.exe"),
            ("file_path", r"%APPDATA%\zx\cfg.dat"), ("file_path", "/tmp/.x/kworkerd"),
            ("registry_key", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\zx"),
            ("mutex", "ZxMtx_1"), ("mutex", r"Global\ZxMutex_9917"),
            ("guid", "{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}"), ("cve", "CVE-2021-44228"),
            ("attack_technique", "T1190"), ("attack_technique", "T1055.001"),
            ("command", "vssadmin delete shadows /all /quiet")]
    for w in want:
        assert w in tv, w
    out = nlp.extract_sync(text, mode="spacy")
    apis = {i["value"] for i in out["indicators"] if i["type"] == "api_import"}
    assert {"VirtualAllocEx", "CreateRemoteThread"} <= apis

def test_no_false_indicators_from_code_names_versions_and_files():
    text = "Uses System.Net.Http, version 4.0.0.0, reads readme.txt and config.json."
    tv = types_values(find_iocs(text))
    assert not any(t in ("domain", "ip_address") for t, _ in tv), tv
    assert ("file", "readme.txt") in tv

def test_family_and_actor_entities():
    out = nlp.extract_sync("The LockBit ransomware and AsyncRAT were used by Wizard Spider. "
                           "Chaos is a word here.\nChaos ransomware also appeared.", mode="spacy")
    fams = {f["name"] for f in out["entities"]["families"]}
    assert {"LockBit", "AsyncRAT", "Chaos"} <= fams
    assert "Wizard Spider" in {a["name"] for a in out["entities"]["actors"]}
    plain = nlp.extract_sync("Chaos is a word here.", mode="spacy")
    assert not plain["entities"]["families"]       # a plain word needs a malware cue

# ── context ──────────────────────────────────────────────────────────────────
def ctx_of(text, value):
    for i in nlp.extract_sync(text, mode="spacy")["indicators"]:
        if i["value"] == value:
            return i["context"], i["cue"]
    raise AssertionError(f"{value} not extracted")

def test_benign_and_malicious_context():
    assert ctx_of("The malware beacons to 45.77.10.3 every minute.", "45.77.10.3")[0] == "malicious"
    assert ctx_of("It drops zxsvc.exe into ProgramData.", "zxsvc.exe")[0] == "malicious"
    assert ctx_of("The legitimate svchost.exe is used.", "svchost.exe") == ("benign", "legitimate")
    assert ctx_of("teams_helper.exe is whitelisted by the customer.", "teams_helper.exe")[0] == "benign"
    assert ctx_of("signed by Microsoft: msupd.exe", "msupd.exe")[0] == "benign"
    assert ctx_of("The file report_q3.pdf was opened.", "report_q3.pdf")[0] == "unclear"

def test_negation():
    assert ctx_of("The domain microsoft.com is not malicious.", "microsoft.com") == \
        ("benign", "not malicious")
    assert ctx_of("updater9.exe is not legitimate.", "updater9.exe")[0] == "malicious"

def test_nearest_cue_and_list_items_dont_leak():
    text = ("The legitimate explorer.exe is abused; the malware drops zxdrop.exe.\n"
            "- notepad.exe: benign\n- zxload.exe: payload\n")
    assert ctx_of(text, "explorer.exe")[0] == "benign"
    assert ctx_of(text, "zxdrop.exe")[0] == "malicious"
    assert ctx_of(text, "notepad.exe")[0] == "benign"
    assert ctx_of(text, "zxload.exe")[0] == "malicious"
    # a cue inside an indicator doesn't count ("c2" in c2-update.top)
    assert ctx_of("Seen: c2-update.top", "c2-update.top")[0] == "unclear"

def test_benign_appositive_overrides_activity_verb():
    # the reported bug: "contacts" was the nearest cue and made it malicious
    text = "It also contacts update.microsoft.com, which is a legitimate Microsoft update server."
    assert ctx_of(text, "update.microsoft.com") == ("benign", "legitimate")

def test_benign_after_the_indicator():
    assert ctx_of("Connections to time.windows.com are expected traffic.",
                  "time.windows.com")[0] == "benign"
    assert ctx_of("The agent reads teamsync_helper.exe, which is whitelisted by IT.",
                  "teamsync_helper.exe")[0] == "benign"

def test_benign_before_the_indicator_beats_a_strong_cue_in_the_clause():
    assert ctx_of("It uses the legitimate msiexec.exe to install the payload.",
                  "msiexec.exe")[0] == "benign"
    assert ctx_of("The legitimate explorer.exe is abused by the implant.",
                  "explorer.exe")[0] == "benign"

def test_negated_descriptors():
    assert ctx_of("The tool connects to 203.0.113.9, which is not malicious.",
                  "203.0.113.9") == ("benign", "not malicious")
    assert ctx_of("helper9.exe is not legitimate.", "helper9.exe")[0] == "malicious"

def test_mixed_sentences_keep_each_indicator_apart():
    text = ("The malware beacons to evil-sync.top and also contacts update.microsoft.com, "
            "which is a legitimate update server.")
    assert ctx_of(text, "evil-sync.top")[0] == "malicious"
    assert ctx_of(text, "update.microsoft.com")[0] == "benign"
    text = "The dropper writes zxdrop.exe, while teams_helper.exe is whitelisted."
    assert ctx_of(text, "zxdrop.exe")[0] == "malicious"
    assert ctx_of(text, "teams_helper.exe")[0] == "benign"
    text = "It queries google.com and 8.8.8.8; both are legitimate services."
    assert ctx_of(text, "google.com")[0] == ctx_of(text, "8.8.8.8")[0] == "benign"

def test_weak_activity_verbs_alone_are_unclear():
    assert ctx_of("The host connects to 198.51.100.7 on port 443.", "198.51.100.7") == \
        ("unclear", "connects to (activity only)")
    assert ctx_of("The sample resolves sync-check-cdn.top at start-up.",
                  "sync-check-cdn.top")[0] == "unclear"
    # a weak verb plus a strong cue: the strong cue decides
    assert ctx_of("The implant connects to 198.51.100.8 for C2.", "198.51.100.8")[0] == "malicious"

# ── merge, modes ─────────────────────────────────────────────────────────────
SAMPLES = [
    r"Connects to 10.1.2.3 and http://bad.example.com/a. ; drops C:\Temp\x.exe,"
    r" HKCU\Software\Run\x and calls VirtualAlloc, LoadLibrary, payload.dll.",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\updater and evil.top",
]

def test_merge_never_drops_regex_results():
    for text in SAMPLES + [open(os.path.join(BACKEND, "eval", "samples", f), encoding="utf-8").read()
                           for f in os.listdir(os.path.join(BACKEND, "eval", "samples"))]:
        regex = nlp.regex_extractor.extract(text)
        merged = nlp.extract_sync(text, mode="spacy")["indicators"]
        by = {(i["type"], i["value"]): i for i in merged}
        for r in regex:                          # the exact regex value, every time
            assert (r["type"], r["value"]) in by, r
            assert by[(r["type"], r["value"])]["found_by"] in ("regex", "both")

def test_merge_marks_both_and_keeps_nlp_only():
    merged = nlp.merge([{"type": "domain", "value": "evil.top"}],
                       [{"type": "domain", "value": "EVIL.top", "context": "malicious"},
                        {"type": "hash", "value": "a" * 32}])
    assert merged[0]["found_by"] == "both" and merged[0]["value"] == "evil.top"
    assert merged[0]["context"] == "malicious"
    assert merged[1]["found_by"] == "nlp"

def test_old_bug_google_results_no_longer_discard_regex():
    # before Phase 2D, any Google answer replaced the regex results
    text = SAMPLES[0]
    calls = []

    class Resp:
        status_code = 200
        def json(self): return {"entities": [{"name": "10.1.2.3", "type": "OTHER"}]}

    async def fake_post(self, url, **kw):
        calls.append(kw)
        return Resp()
    orig = httpx.AsyncClient.post
    httpx.AsyncClient.post = fake_post
    try:
        out = asyncio.run(nlp.extract(text, mode="spacy+gcp", gcp_key="k"))
    finally:
        httpx.AsyncClient.post = orig
    assert calls
    regex = nlp.regex_extractor.extract(text)
    assert types_values(regex) <= types_values(out["indicators"])

def test_nlp_mode_switching():
    text = "Beacons to 45.77.10.3 and hxxp://evil[.]com/x; the LockBit ransomware."
    os.environ["NLP_MODE"] = "regex"
    try:
        assert nlp.configured_mode() == "regex"
        out = asyncio.run(main.extract_artifact(text))
        assert out["mode"] == "regex"
        assert {i["found_by"] for i in out["indicators"]} == {"regex"}
        assert not out["entities"]["families"]
        assert ("url", "http://evil.com/x") not in types_values(out["indicators"])
        os.environ["NLP_MODE"] = "spacy"
        out = asyncio.run(main.extract_artifact(text))
        assert out["mode"] == "spacy" and ("url", "http://evil.com/x") in types_values(out["indicators"])
        assert out["entities"]["families"]
        os.environ["NLP_MODE"] = "something-else"
        assert nlp.configured_mode() == "spacy"
    finally:
        os.environ.pop("NLP_MODE", None)

# ── Google: never by default; key in the header ─────────────────────────────
class RecordPost:
    def __init__(self, entities=()):
        self.calls, self.entities = [], list(entities)
    def __enter__(self):
        rec = self

        class Resp:
            status_code = 200
            def json(self): return {"entities": rec.entities}

        async def fake_post(client, url, **kw):
            rec.calls.append({"url": str(url), **kw})
            return Resp()
        self.orig = httpx.AsyncClient.post
        httpx.AsyncClient.post = fake_post
        return self
    def __exit__(self, *a):
        httpx.AsyncClient.post = self.orig

def test_no_google_call_in_the_default_mode():
    orig_key = main.GCP_NLP_API_KEY
    main.GCP_NLP_API_KEY = "test-key-should-not-be-used"
    try:
        with RecordPost() as rec:
            asyncio.run(main.extract_artifact(SAMPLES[0]))                   # default: spacy
            asyncio.run(nlp.extract(SAMPLES[0], mode="regex", gcp_key="k"))
            asyncio.run(nlp.extract(SAMPLES[0], mode="spacy+gcp", gcp_key=""))  # no key
        assert rec.calls == []
    finally:
        main.GCP_NLP_API_KEY = orig_key

def test_google_key_goes_in_the_header():
    with RecordPost([{"name": "203.0.113.77", "type": "OTHER"},
                     {"name": "Emotet", "type": "OTHER"}]) as rec:
        out = asyncio.run(nlp.extract("Seen at 203.0.113.77 by the analyst.", mode="spacy+gcp",
                                      gcp_key="SECRET-KEY-123"))
    assert len(rec.calls) == 1
    call = rec.calls[0]
    assert "SECRET-KEY-123" not in call["url"] and "key=" not in call["url"]
    assert call["headers"]["x-goog-api-key"] == "SECRET-KEY-123"
    ip = next(i for i in out["indicators"] if i["value"] == "203.0.113.77")
    assert set(ip["extractors"]) == {"regex", "spacy", "gcp"} and ip["found_by"] == "both"
    assert "Emotet" in {f["name"] for f in out["entities"]["families"]}

# ── missing model ────────────────────────────────────────────────────────────
def test_missing_spacy_model_falls_back_to_regex():
    logs = []
    saved = pipeline.MODEL
    pipeline.MODEL = "xx_model_that_is_not_installed"
    pipeline.reset_for_tests()
    try:
        out = nlp.extract_sync(SAMPLES[0], mode="spacy", log=logs.append)
        assert out["mode"] == "regex" and "not installed" in out["fallback"]
        assert types_values(out["indicators"]) == types_values(nlp.regex_extractor.extract(SAMPLES[0]))
        assert any("spaCy unavailable" in line for line in logs)
        # an upload still works
        client = TestClient(main.app)
        client.post("/auth/register", json={"username": "nomodel", "password": "Test-Passw0rd-2026"})
        tok = client.post("/auth/login", data={"username": "nomodel", "password": "Test-Passw0rd-2026"}).json()
        r = client.post("/artifacts/upload", headers={"Authorization": "Bearer " + tok["access_token"]},
                        files={"file": ("r.txt", SAMPLES[0].encode())})
        assert r.status_code == 200, r.text
    finally:
        pipeline.MODEL = saved
        pipeline.reset_for_tests()

# ── downstream: benign-context indicators never strong ──────────────────────
ARTIFACT = (r"The legitimate helper zxsync_agent77.exe is signed by Microsoft and whitelisted."
            "\nThe malware creates mutex Global\\ZxMutex_9917, drops zxdrop_payload31.exe and "
            "beacons to zx-c2-update.top.\n")

def assess(strings):
    return [{"kind": classify.classify_string(s["value"]), "ti": None, "benign_hits": 0,
             "files": 20} for s in strings]

def build(indicators):
    spec = {"rule_name": "Zx_Test", "description": "t", "threat_level": "high", "rationale": "t",
            "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": f"s{i}", "kind": "text", "value": v} for i, v in enumerate(
                ["zxsync_agent77.exe", "Global\\ZxMutex_9917", "zxdrop_payload31.exe"])]}
    return rb.build_rule(spec, indicators, ARTIFACT, fallback_name="t.txt", policy="tiered",
                         assess=assess, map_mitre=lambda s, f: {"techniques": [],
                                                                  "family_software": None,
                                                                  "notes": []},
                         tier_options=dict(candidates=extract_candidates(ARTIFACT, indicators),
                                           map_observed=lambda ids, f: attack.observed_behaviours(
                                               ARTIFACT, None, exclude_ids=ids, family=f)))

def tiers(built):
    return {r["value"]: (r["tier"], r["reason"]) for r in built["candidates"] if r.get("tier")}

def test_benign_context_indicator_is_never_strong():
    merged = nlp.extract_sync(ARTIFACT, mode="spacy")["indicators"]
    by = {i["value"]: i["context"] for i in merged}
    assert by["zxsync_agent77.exe"] == "benign" and by["zxdrop_payload31.exe"] == "malicious"
    t = tiers(build(merged))
    assert t["zxsync_agent77.exe"][0] == "medium" and "benign context" in t["zxsync_agent77.exe"][1]
    assert t["zxdrop_payload31.exe"][0] == "strong"
    assert t["Global\\ZxMutex_9917"][0] == "strong"
    # regex mode: no context, so the old tiering applies unchanged
    t = tiers(build(nlp.regex_extractor.extract(ARTIFACT)))
    assert t["zxsync_agent77.exe"][0] == "strong"

def test_prompt_marks_benign_context():
    merged = nlp.extract_sync(ARTIFACT, mode="spacy")["indicators"]
    _, prompt = main._build_prompt("t.txt", merged, ARTIFACT)
    line = next(l for l in prompt.splitlines() if "zxsync_agent77.exe" in l and l.startswith("- ["))
    assert "benign context" in line

# ── API: stored and returned ────────────────────────────────────────────────
class FakeOllama:
    async def __call__(self, model, system, prompt, schema=None):
        return json.dumps({
            "rule_name": "Zx_Loader", "description": "test", "threat_level": "high",
            "rationale": "test", "target_family": "", "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": "a", "kind": "text", "value": "zxdrop_payload31.exe"},
                        {"id": "b", "kind": "text", "value": "Global\\ZxMutex_9917"},
                        {"id": "c", "kind": "text", "value": "zx-c2-update.top"}]}), ""

def test_upload_stores_found_by_context_and_entities():
    main._call_ollama = FakeOllama()
    client = TestClient(main.app)
    client.post("/auth/register", json={"username": "nlpuser", "password": "Test-Passw0rd-2026"})
    tok = client.post("/auth/login", data={"username": "nlpuser", "password": "Test-Passw0rd-2026"}).json()
    h = {"Authorization": "Bearer " + tok["access_token"]}
    text = ARTIFACT + "Seen with the LockBit ransomware at hxxp://zx-c2-update[.]top/gate.\n"
    r = client.post("/artifacts/upload", headers=h, files={"file": ("r.txt", text.encode())})
    assert r.status_code == 200, r.text
    d = client.get(f"/artifacts/{r.json()['artifact_id']}/rule", headers=h).json()
    by = {i["value"]: i for i in d["indicators"]}
    assert by["zxsync_agent77.exe"]["context"] == "benign"
    assert by["http://zx-c2-update.top/gate"]["found_by"] == "nlp"
    assert by["http://zx-c2-update.top/gate"]["defanged"] is True
    assert by["zxdrop_payload31.exe"]["found_by"] == "both"
    assert d["artifact"]["nlp_mode"] == "spacy"
    assert "LockBit" in {f["name"] for f in d["artifact"]["nlp_entities"]["families"]}
    conn = sqlite3.connect(main.DB_PATH)
    action = json.loads(conn.execute("SELECT details FROM audit_logs WHERE action='upload' "
                                     "ORDER BY id DESC").fetchone()[0])
    conn.close()
    assert action["nlp_mode"] == "spacy" and action["nlp_found"]["nlp"] > 0

if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:
            failed += 1
            import traceback
            traceback.print_exc()
            print(f"FAIL {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
