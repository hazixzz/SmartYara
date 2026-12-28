"""Phase 3A tests: rule-quality fixes (a-j), static validation,
the automated review checklist and approval rules.
Run from backend/: python test_phase3a.py  (also works with pytest).
No network: threat intel is off or faked, the ATT&CK index is a small fake,
the clean-file corpus is a tiny folder made here, the LLM is a fake."""
import asyncio, json, os, sqlite3, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"),
    "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-phase3a-tests-only-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "INTEL_REFRESH_RATE_LIMIT": "1000/minute",
    "VALIDATE_RATE_LIMIT": "1000/minute",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import main, rule_builder as rb
from intel import attack, classify, confidence
from intel.analyze import analyze_rule
from intel.candidates import extract_candidates
from validation import static_validation
from validation.benign_scan import BenignCorpus
from fastapi.testclient import TestClient

def run(coro):
    return asyncio.run(coro)

# ── fixtures: a fake ATT&CK index, clean files, artifacts ────────────────────
def _tech(name):
    return {"name": name, "tactics": ["x"], "revoked": False, "deprecated": False, "url": None}
FAKE_INDEX = {"attack_version": "test", "software": {}, "techniques": {
    t: _tech(n) for t, n in [
        ("T1055", "Process Injection"), ("T1112", "Modify Registry"), ("T1106", "Native API"),
        ("T1547.001", "Registry Run Keys / Startup Folder"), ("T1486", "Data Encrypted for Impact"),
        ("T1490", "Inhibit System Recovery"), ("T1555.003", "Credentials from Web Browsers"),
        ("T1539", "Steal Web Session Cookie"), ("T1567", "Exfiltration Over Web Service"),
        ("T1071.001", "Web Protocols"), ("T1033", "System Owner/User Discovery"),
        ("T1059.003", "Windows Command Shell"), ("T1070.004", "File Deletion"),
        ("T1056.001", "Keylogging"), ("T1115", "Clipboard Data"), ("T1071.003", "Mail Protocols"),
        ("T1083", "File and Directory Discovery"), ("T1105", "Ingress Tool Transfer")]}}
attack._index_cache[attack.INDEX_PATH] = FAKE_INDEX   # the app's own lookups use it too

def fake_pe(body: bytes) -> bytes:
    header = bytearray(b"MZ" + b"\0" * 62)
    header[0x3C:0x40] = (64).to_bytes(4, "little")
    return bytes(header) + b"PE\0\0" + body

for i in range(20):
    with open(os.path.join(BENIGN_DIR, f"clean{i}.dll"), "wb") as f:
        f.write(fake_pe(b"kernel32.dll CreateFileW GetProcAddress harmless text " * 4))
with open(os.path.join(BENIGN_DIR, "manifest.json"), "w") as f:
    json.dump({"files": [{"name": f"clean{i}.dll"} for i in range(20)]}, f)
main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)   # the folder above, not a real corpus
CORPUS = main.BENIGN

PE_ARTIFACT = ("Sandbox report (synthetic). File type: PE32 executable\n"
               "Process: loader_zx81.exe\n"
               "Mutex: Global\\ZxMutex_9917\n"
               "VirtualAllocEx, WriteProcessMemory, CreateRemoteThread into explorer.exe\n"
               "RegSetValueExA HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\zxload\n"
               "GET http://zx-c2-update.top/gate.php\n")
GUARD = rb.guard_for("windows_pe")
GOOD_RULE = f'''rule ZxLoader_Injector {{
    meta:
        description = "test loader"
        author = "SmartYARA"
        date = "2026-12-03"
        generated_by = "test"
        threat_level = "high"
        target_type = "windows_pe"
        confidence = "medium"
    strings:
        $s_strong_1 = "loader_zx81.exe" ascii wide nocase
        $s_strong_2 = "Global\\\\ZxMutex_9917" ascii wide
        $s_med_1 = "zx-c2-update.top" ascii wide nocase
        $s_med_2 = "HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\zxload" ascii wide nocase
        $s_weak_1 = "CreateRemoteThread" ascii wide fullword
    condition:
        {GUARD} and ((1 of ($s_strong_*) or 2 of ($s_med_*)) and 2 of them)
}}'''

def intel_for(rule_text, artifact=PE_ARTIFACT, corpus=CORPUS, family=None):
    return run(analyze_rule(rule_text, artifact_text=artifact, target_family=family,
                            ti_mode="off", corpus=corpus, attack_index=FAKE_INDEX))

def report_for(rule_text, artifact=PE_ARTIFACT, intel=None, **kw):
    intel = intel or intel_for(rule_text, artifact)
    return static_validation.run_static(rule_text, intel=intel, artifact_text=artifact,
                                        indicators=main.extract_indicators_regex(artifact), **kw)

def check(report, cid):
    return next(c for c in report["checks"] if c["id"] == cid)

def lint_item(report, item):
    return next(i for i in check(report, "lint")["details"]["items"] if i["id"] == item)

# ── Part 2: each static validation check, pass and fail ──────────────────────
GOOD = report_for(GOOD_RULE)

def test_static_good_rule_has_no_fail():
    assert GOOD["overall"] in ("pass", "warn")
    assert not [c["id"] for c in GOOD["checks"] if c["status"] == "fail"], GOOD["checks"]
    for cid in ("compile_yara_python", "condition", "grounding", "benign_scan",
                "attack_mapping", "file_type", "robustness"):
        assert check(GOOD, cid)["status"] == "pass", check(GOOD, cid)

def test_compile_checks_pass_and_fail():
    bad = 'rule Broken { strings: $a = "abcd" condition: $a and $missing }'
    st, _ = static_validation.compile_yara_python(bad)
    assert st == "fail"
    st, reason, _ = static_validation.compile_yara_x(bad)
    assert st == "fail" and "YARA-X" in reason
    assert static_validation.compile_yara_x(GOOD_RULE)[0] == "pass"

def test_yara_x_missing_is_a_warning():
    saved = sys.modules.get("yara_x")
    sys.modules["yara_x"] = None   # makes "import yara_x" raise ImportError
    try:
        st, reason, _ = static_validation.compile_yara_x(GOOD_RULE)
        report = report_for(GOOD_RULE)
    finally:
        if saved is not None:
            sys.modules["yara_x"] = saved
        else:
            sys.modules.pop("yara_x", None)
    assert st == "warn" and "not installed" in reason
    assert check(report, "compile_yara_x")["status"] == "warn"
    row = next(r for r in report["checklist"] if r["id"] == "compiles")
    assert row["status"] == "warn"

def test_lint_pass_and_fail():
    assert check(GOOD, "lint")["status"] == "pass", check(GOOD, "lint")["reason"]
    loose = GOOD_RULE.replace("((1 of ($s_strong_*) or 2 of ($s_med_*)) and 2 of them)",
                              "(all of them or true)").replace('        target_type = "windows_pe"\n', "")
    r = report_for(loose)
    assert lint_item(r, "or_true")["status"] == "fail"
    assert lint_item(r, "meta")["status"] == "warn" and "target_type" in lint_item(r, "meta")["reason"]
    assert r["overall"] == "fail"
    lone = 'rule SomeRule { strings: $a = "loader_zx81.exe" $b = "zx-c2-update.top" ' \
           f'condition: {GUARD} or all of them }}'
    assert lint_item(report_for(lone), "filetype_and")["status"] == "fail"
    short = GOOD_RULE.replace('"CreateRemoteThread" ascii wide fullword', '"zx" ascii wide')
    assert lint_item(report_for(short), "short_strings")["status"] == "warn"

def test_condition_pass_and_fail():
    weak_only = '''rule WeakOnly_Test {
    strings:
        $a = "CreateRemoteThread"
        $b = "VirtualAllocEx"
        $c = "loader_zx81.exe"
    condition:
        2 of them
}'''
    r = report_for(weak_only)
    assert check(r, "condition")["status"] == "fail"
    assert "weak strings alone" in check(r, "condition")["reason"]
    # 1 medium + weak can fire with no strong: breaks the policy (1 strong or 2 medium)
    one_med = '''rule OneMedium_Test {
    strings:
        $a = "zx-c2-update.top"
        $b = "CreateRemoteThread"
        $c = "VirtualAllocEx"
    condition:
        2 of them
}'''
    assert check(report_for(one_med), "condition")["status"] == "fail"

def test_grounding_pass_and_fail():
    made_up = GOOD_RULE.replace("zx-c2-update.top", "never-in-report.top").replace(
        "loader_zx81.exe", "invented_name.exe").replace("Global\\\\ZxMutex_9917", "Global\\\\Nope")
    r = report_for(made_up)
    g = check(r, "grounding")
    assert g["status"] == "fail" and len(g["details"]["ungrounded"]) == 3

def test_benign_scan_pass_and_fail_lists_files():
    assert check(GOOD, "benign_scan")["status"] == "pass"
    dirty = os.path.join(TMP, "dirty")
    os.makedirs(dirty)
    for i in range(20):
        with open(os.path.join(dirty, f"f{i}.dll"), "wb") as f:
            f.write(fake_pe(b"plain"))
    with open(os.path.join(dirty, "bad.dll"), "wb") as f:
        f.write(fake_pe(b"loader_zx81.exe zx-c2-update.top Global\\ZxMutex_9917"))
    corpus = BenignCorpus(dirty, os.path.join(TMP, "dirty.db"))
    r = report_for(GOOD_RULE, intel=intel_for(GOOD_RULE, corpus=corpus))
    b = check(r, "benign_scan")
    assert b["status"] == "fail" and "bad.dll" in b["reason"]
    assert r["confidence"]["level"] == "low"
    # no corpus at all: a warning, not a pass
    r = report_for(GOOD_RULE, intel=intel_for(GOOD_RULE, corpus=None))
    assert check(r, "benign_scan")["status"] == "warn"

def _with_ti(intel, verdicts):
    for s in intel["strings"]:
        if s["value"] in verdicts:
            v = verdicts[s["value"]]
            s["ti"] = {"verdict": v, "checked": True, "families": ["OtherFam"] if v ==
                       "verified_other_family" else ["TestFam"], "notes": [],
                       "sources": [{"provider": "threatfox", "families": ["TestFam"],
                                    "reference": "https://threatfox.abuse.ch/ioc/1/"}]}
    return intel

def test_threat_intel_pass_warn_and_fail():
    # nothing verifiable (TI off): warn, with the reason
    t = check(GOOD, "threat_intel")
    assert t["status"] == "warn" and "were not run" in t["reason"], t
    ok = _with_ti(intel_for(GOOD_RULE, family="TestFam"), {"zx-c2-update.top": "verified_family"})
    assert check(report_for(GOOD_RULE, intel=ok), "threat_intel")["status"] == "pass"
    bad = _with_ti(intel_for(GOOD_RULE, family="TestFam"),
                   {"zx-c2-update.top": "verified_other_family"})
    r = report_for(GOOD_RULE, intel=bad)
    assert check(r, "threat_intel")["status"] == "fail" and r["overall"] == "fail"

def test_attack_mapping_pass_and_warn():
    a = check(GOOD, "attack_mapping")
    assert a["status"] == "pass"
    detected = {t["id"] for t in GOOD["detected_techniques"]}
    observed = {t["id"] for t in GOOD["observed_behaviours"]}
    assert {"T1055", "T1547.001"} <= detected
    assert "T1112" in observed and not (detected & observed)   # RegSetValueEx: artifact only
    no_attack = GOOD_RULE.replace('"CreateRemoteThread" ascii wide fullword',
                                  '"explorer.exe" ascii wide nocase').replace(
        '"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\zxload"',
        '"Sandbox report (synthetic)"')
    r = report_for(no_attack)
    a = check(r, "attack_mapping")
    # nothing detected, but the artifact shows behaviours with evidence: PASS with a note
    assert a["status"] == "pass" and "no technique proved by the rule's own strings" in a["reason"]
    assert "observed in the artifact with evidence" in a["reason"] and "T1055" in a["reason"]
    assert 'mitre_attack' not in no_attack     # meta stays detected-only
    # no evidence anywhere: WARN
    plain = "Report: loader_zx81.exe contacted zx-c2-update.top\n"
    r = report_for(no_attack, artifact=plain)
    a = check(r, "attack_mapping")
    assert a["status"] == "warn" and not r["detected_techniques"] and not r["observed_behaviours"]

def test_file_type_pass_and_fail():
    assert check(GOOD, "file_type")["status"] == "pass"
    no_guard = GOOD_RULE.replace(f"{GUARD} and ", "")
    r = report_for(no_guard)   # meta says windows_pe, condition has no MZ check
    assert check(r, "file_type")["status"] == "fail"
    note_with_mz = GOOD_RULE.replace('target_type = "windows_pe"', 'target_type = "ransom_note"')
    intel = intel_for(note_with_mz)
    intel["blocks"][0]["target_type"] = "ransom_note"   # as if the note rule had an MZ check
    assert check(report_for(note_with_mz, intel=intel), "file_type")["status"] == "fail"

def test_robustness_pass_and_warn():
    assert check(GOOD, "robustness")["status"] == "pass"
    fragile = f'''rule Fragile_Test {{
    meta:
        target_type = "windows_pe"
    strings:
        $s_strong_1 = "loader_zx81.exe" ascii wide nocase
        $s_weak_1 = "CreateRemoteThread" ascii wide fullword
        $s_weak_2 = "VirtualAllocEx" ascii wide fullword
    condition:
        {GUARD} and ($s_strong_1 and 2 of them)
}}'''
    rb_ = check(report_for(fragile), "robustness")
    assert rb_["status"] == "warn" and "$s_strong_1 must always match" in rb_["reason"]
    assert "only 1 strong/medium" in rb_["reason"]

def test_confidence_never_high_without_lab_and_self_check_is_info():
    ok = _with_ti(intel_for(GOOD_RULE, family="TestFam"), {"zx-c2-update.top": "verified_family"})
    r = report_for(GOOD_RULE, intel=ok)
    assert r["confidence"]["level"] == "medium" and "Ubuntu SIEM" in r["confidence"]["reason"]
    lab = report_for(GOOD_RULE, intel=ok, siem={"status": "pass"})
    assert lab["confidence"]["level"] == "high"
    assert next(x for x in lab["checklist"] if x["id"] == "ubuntu_siem")["status"] == "pass"
    sc = check(r, "self_check")
    assert sc["status"] == "info" and "malware file, not the report" in sc["reason"]
    assert sc["details"]["matched"] == ["ZxLoader_Injector"]

def test_checklist_rows():
    ids = [r["id"] for r in GOOD["checklist"]]
    assert ids == ["compiles", "name_meta", "strings", "condition", "no_fp", "threat_intel",
                   "mitre", "file_type", "kali_lab", "ubuntu_siem"]
    lab = next(r for r in GOOD["checklist"] if r["id"] == "ubuntu_siem")
    assert lab["status"] == "warn" and "not run yet" in lab["reason"]

# ── Part 1: rule-quality fixes (a-j) ─────────────────────────────────────────
def test_a_generic_file_names_never_strong():
    for name in ("payload.bin", "update.exe", "setup.exe", "data.bin", "config.ini",
                 "temp.dat", "install.exe", "setup2.exe"):
        assert classify.tier_for(name, "file_name")[0] == "medium", name
        assert classify.tier_for(name, "file_name", benign_hits=1)[0] == "weak", name
    assert classify.tier_for("svchost.exe", "file_name")[0] == "weak"
    assert classify.tier_for("loader_zx81.exe", "file_name")[0] == "strong"
    assert classify.tier_for(r"C:\Users\Public\payload.bin", "file_path")[0] == "medium"

def assess_simple(strings):
    return [{"kind": classify.classify_string(s["value"]) if s["string_type"] == "text"
             else "generic_text", "ti": None, "benign_hits": 0, "files": 20} for s in strings]

def build(values, artifact, *, candidates=None, family=None, **opts):
    spec = {"rule_name": "Test_Rule", "description": "test", "threat_level": "high",
            "rationale": "test", "condition": {"type": "n_of", "n": opts.pop("n", 2)},
            "strings": [{"id": f"s{i}", "kind": "text", "value": v} for i, v in enumerate(values)]}
    if family:
        spec["target_family"] = family
    return rb.build_rule(spec, main.extract_indicators_regex(artifact), artifact,
                         fallback_name="t.txt", policy="tiered", assess=opts.pop("assess", assess_simple),
                         map_mitre=lambda s, f: attack.mitre_mapping(s, family=f, index=FAKE_INDEX),
                         tier_options=dict(candidates=candidates or [], map_observed=lambda ids, f:
                                           attack.observed_behaviours(artifact, None, exclude_ids=ids,
                                                                      family=f, index=FAKE_INDEX),
                                           **opts))

WEAK_MIX = ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",   # api_name
            "cmd.exe /c whoami", "vssadmin delete shadows /all /quiet",     # command_line
            "192.168.1.50", "10.0.0.7"]                                     # private ip

def test_b_weak_strings_are_capped():
    artifact = "PE32 executable loader_zx81.exe\n" + "\n".join(WEAK_MIX)
    out = build(["loader_zx81.exe"] + WEAK_MIX, artifact)
    tiers = [s["tier"] for s in out["strings"]]
    assert tiers.count("weak") == 3          # strong+medium (1) + 2
    more = ["Global\\ZxMutex_9917", "zx-c2-update.top", "C:\\Users\\Public\\zx_cache.dat"]
    out = build(["loader_zx81.exe"] + more + WEAK_MIX, artifact + "\n" + "\n".join(more), max_weak=4)
    assert [s["tier"] for s in out["strings"]].count("weak") == 4   # RULE_MAX_WEAK
    reasons = [c["reason"] for c in out["candidates"] if c["status"] == "not_used"]
    assert sum("weak-string cap" in r for r in reasons) == 2       # 6 left after the kind cap
    assert sum("kind cap" in r and "api_name" in r for r in reasons) == 1   # the 3rd API name

# ── follow-ups: string diversity, encoding for unknown targets ───────────────
def kinds_of(out, block="main"):
    return [s["kind"] for s in out["strings"] if s["block"] == block]

def test_diversity_at_most_two_per_kind_and_unused_kinds_preferred():
    onions = ["lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion",
              "lockbitsup4yezcd5enk5unncx3zcy7kw6wllyqmiyhvanjj352jayid.onion",
              "lockbitsap2oaqhcun3syvbqt6n5nzt7fqosc6jdlmsfleu3ka4k2did.onion"]
    cands = extract_candidates(LOCKBIT_LIKE, main.extract_indicators_regex(LOCKBIT_LIKE))
    # the model picks 3 onions + the .hta, like the reviewed LockBit rule
    out = build(["LockBit_Ransomware.hta"] + onions, LOCKBIT_LIKE, candidates=cands,
                family="LockBit")
    kinds = kinds_of(out)
    assert max(kinds.count(k) for k in set(kinds)) <= 2, kinds
    assert len(set(kinds)) >= 3, kinds
    values = {s["value"] for s in out["strings"] if s["block"] == "main"}
    assert "Restore-My-Files.txt" in values and ".lockbit" in values
    assert "{2C5F9FCC-F266-43F6-BFD7-838DAE269E11}" in values
    third = [c for c in out["candidates"] if c["value"] in onions and c["status"] == "not_used"]
    assert len(third) == 1 and "kind cap" in third[0]["reason"]
    # RULE_MAX_PER_KIND (passed in by main.RULE_OPTIONS) is honoured
    wider = build(["LockBit_Ransomware.hta"] + onions, LOCKBIT_LIKE, candidates=cands,
                  family="LockBit", max_per_kind=3)
    assert sum(".onion" in s["value"] for s in wider["strings"] if s["block"] == "main") == 3
    assert main.RULE_OPTIONS["max_per_kind"] == 2
    # a strong candidate of a new kind is never "not needed" below RULE_MAX_STRINGS
    for c in out["candidates"]:
        if c["status"] == "not_used" and c["tier"] == "strong":
            assert c["kind"] in kinds, c

def test_onion_as_url_and_host_is_one_ioc_and_note_rule_needs_two():
    urls = ["http://lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion",
            "http://lockbitsup4yezcd5enk5unncx3zcy7kw6wllyqmiyhvanjj352jayid.onion",
            "http://lockbitsap2oaqhcun3syvbqt6n5nzt7fqosc6jdlmsfleu3ka4k2did.onion"]
    cands = extract_candidates(LOCKBIT_LIKE, main.extract_indicators_regex(LOCKBIT_LIKE))
    out = build(["LockBit_Ransomware.hta"] + urls, LOCKBIT_LIKE, candidates=cands,
                family="LockBit", n=5)   # the model asks for 5 of them
    for block in ("main", "note"):
        onions = [s["value"] for s in out["strings"] if s["block"] == block
                  and ".onion" in s["value"]]
        hosts = {v.split("//")[-1] for v in onions}
        assert len(onions) <= 2 and len(hosts) == len(onions), (block, onions)
    dup = [c for c in out["candidates"] if c["status"] == "not_used"
           and "same indicator" in c["reason"]]
    assert dup, out["candidates"]
    note = next(b for b in out["blocks"] if b["label"] == "note")
    assert note["n_required"] == 2 and "all of them" not in note["condition"]

def test_diversity_new_kind_strong_kept_even_when_enough_strings():
    artifact = PE_ARTIFACT + "Dropped: zx_payload_77.dll\n"
    cands = extract_candidates(artifact, main.extract_indicators_regex(artifact))
    out = build(["Global\\ZxMutex_9917", "zx-c2-update.top", "loader_zx81.exe",
                 "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\zxload"], artifact,
                candidates=cands, min_strong_medium=2)
    values = {s["value"] for s in out["strings"]}
    assert "zx_payload_77.dll" in values   # strong file name, kind already has room
    # with a tiny string limit the cap wins over diversity
    small = build(["Global\\ZxMutex_9917", "zx-c2-update.top"], artifact, candidates=cands,
                  max_strings=2)
    assert len([s for s in small["strings"] if s["block"] == "main"]) == 2

def test_companion_rule_mixes_note_file_phrases_and_two_onions():
    note_text = LOCKBIT_LIKE + 'Note text: "All your important files are encrypted and stolen"\n'
    cands = extract_candidates(note_text, main.extract_indicators_regex(note_text))
    out = build(REVIEWED, note_text, candidates=cands, family="LockBit")
    assert out["companion"]["generated"] is True
    note = [s for s in out["strings"] if s["block"] == "note"]
    kinds = [s["kind"] for s in note]
    assert kinds.count("domain") <= 2 and "file_name" in kinds and "ransom_note_text" in kinds, kinds

def test_unknown_target_text_strings_get_ascii_wide():
    s = {"value": "zx-c2-update.top", "kind": "domain", "string_type": "text"}
    assert rb.string_modifiers(s, "unknown", "") == ["ascii", "wide", "nocase"]
    assert rb.string_modifiers(s, "linux_elf", "") == ["nocase"]
    out = build(["zx-c2-update.top", "zx_backdoor_cfg.ini"], "zx-c2-update.top zx_backdoor_cfg.ini")
    assert out["target_type"] == "unknown"
    assert '"zx-c2-update.top" ascii wide nocase' in out["rule_text"]

SAMPLES = os.path.join(BACKEND, "eval", "samples")

def _observed(sample):
    text = open(os.path.join(SAMPLES, sample), encoding="utf-8").read()
    return {t["id"] for t in attack.observed_behaviours(text, None, index=FAKE_INDEX)["techniques"]}

def test_c_detected_vs_observed_and_sample_behaviours():
    out = build(["loader_zx81.exe", "zx-c2-update.top"], PE_ARTIFACT)
    detected = {t["id"] for t in out["mitre"]}
    observed = {t["id"] for t in out["observed"]}
    assert "T1055" in observed and "T1055" not in detected   # APIs only in the artifact
    assert "mitre_attack" not in out["rule_text"] or not observed & set(
        out["rule_text"].split("mitre_attack = ")[1].split("\n")[0].strip('"').split(", "))
    assert "Observed in the artifact" in out["rationale"]
    assert {"T1055", "T1547.001"} <= _observed("injection_runkey_report.txt")
    assert {"T1555.003", "T1539", "T1567"} <= _observed("credential_stealer_browser_log.txt")
    assert {"T1071.001", "T1033"} <= _observed("rat_c2_beacon_log.txt")
    assert {"T1056.001", "T1115", "T1071.003"} <= _observed("keylogger_api_log.txt")

def test_d_brittle_strings_are_dropped():
    log = "2026-11-30 08:00:01 POST http://zx-c2-update.top/gate.php ua=x"
    long_text = "this is an unusually long generic sentence " * 3
    artifact = f"PE32 executable loader_zx81.exe Global\\ZxMutex_9917\n{log}\n{long_text}\n"
    out = build(["loader_zx81.exe", "Global\\ZxMutex_9917", log, long_text.strip()], artifact)
    assert log not in out["rule_text"] and "unusually long" not in out["rule_text"]
    reasons = {c["value"][:10]: c["reason"] for c in out["candidates"] if c["status"] == "dropped"}
    assert any("timestamp" in r for r in reasons.values())
    assert any("longer than 80" in r for r in reasons.values())
    # URLs, registry keys and paths may be long
    assert classify.brittle_reason("http://x.top/" + "a" * 100, "url") is None
    assert classify.brittle_reason("d968a1fb4de606ef1126b5f226cbac76_x.exe", "file_name")
    assert classify.brittle_reason("73E.tmp.bmp", "file_name")
    # a file name cut from the sample's own hash changes with every sample
    md5_line = "MD5: FE51279A28ABA9E129B7215FACC9B848\n"
    assert "sample's hash" in classify.brittle_reason(r"C:\windows\SysWow64\FE5127.ico",
                                                      "file_path", artifact_text=md5_line)
    assert classify.brittle_reason("FE5127.ico", "file_name") is None   # no hash to compare
    assert classify.brittle_reason("ABCDEF.ico", "file_name", artifact_text=md5_line) is None

def test_e_pe_text_strings_get_ascii_wide_and_nocase_only_where_it_makes_sense():
    out = build(["loader_zx81.exe", "Global\\ZxMutex_9917", "zx-c2-update.top", "CreateRemoteThread"],
                PE_ARTIFACT)
    lines = {l.split("=")[1].strip() for l in out["rule_text"].splitlines() if "$s_" in l and "=" in l}
    assert '"loader_zx81.exe" ascii wide nocase' in lines
    assert '"zx-c2-update.top" ascii wide nocase' in lines
    assert '"Global\\\\ZxMutex_9917" ascii wide' in lines            # case matters for a mutex
    assert '"CreateRemoteThread" ascii wide fullword' in lines
    stated = PE_ARTIFACT + "Config string (UTF-16): ZxSecretKey77\n"
    out = build(["loader_zx81.exe", "ZxSecretKey77", "zx-c2-update.top"], stated)
    assert '"ZxSecretKey77" wide' in out["rule_text"]            # the artifact names one encoding

def test_f_guid_kind_and_tiers():
    g = "{2C5F9FCC-F266-43F6-BFD7-838DAE269E11}"
    assert classify.classify_string(g) == "guid"
    assert classify.tier_for(g, "guid")[0] == "medium"
    assert classify.tier_for(g, "guid", ti_verdict="verified_family")[0] == "strong"
    assert classify.context_kind(g, "guid", f"Mutex: {g}\n") == "mutex"
    assert classify.tier_for(g, classify.context_kind(g, "guid", f"Mutex: {g}"))[0] == "strong"

LOCKBIT_LIKE = (
    "Family: LockBit (LockBit 2.0 ransomware)\nFile type : PE32 executable\n"
    "SHA256 : d968a1fb4de606ef1126b5f226cbac768a6d4271e12ffab9eb91f54ea987ed94\n"
    "C:\\Users\\Admin\\Desktop\\LockBit_Ransomware.hta\n"
    "Restore-My-Files.txt  (ransom note)\n"
    "SET HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{2C5F9FCC-F266-43F6-BFD7-838DAE269E11} = x\n"
    "SET HKLM\\SOFTWARE\\Classes\\.lockbit\\(default) = LockBit\n"
    "bcdedit /set {default} bootstatuspolicy ignoreallfailures\n"
    "http://lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion\n"
    "http://lockbitsup4yezcd5enk5unncx3zcy7kw6wllyqmiyhvanjj352jayid.onion\n"
    "http://lockbitsap2oaqhcun3syvbqt6n5nzt7fqosc6jdlmsfleu3ka4k2did.onion\n")
REVIEWED = ["LockBit_Ransomware.hta", "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion",
            "{2C5F9FCC-F266-43F6-BFD7-838DAE269E11}"]

def lockbit_build(**kw):
    cands = extract_candidates(LOCKBIT_LIKE, main.extract_indicators_regex(LOCKBIT_LIKE))
    return build(REVIEWED, LOCKBIT_LIKE, candidates=cands, family="LockBit", **kw)

def test_g_candidates_report_and_robust_top_up():
    out = lockbit_build()
    report = {c["value"]: c for c in out["candidates"]}
    assert report["Restore-My-Files.txt"]["status"] == "kept"        # added from the artifact
    assert "added from the artifact" in report["Restore-My-Files.txt"]["reason"]
    assert report["bcdedit /set {default} bootstatuspolicy ignoreallfailures"]["tier"] == "weak"
    assert report[".lockbit"]["kind"] == "file_extension"
    sha = "d968a1fb4de606ef1126b5f226cbac768a6d4271e12ffab9eb91f54ea987ed94"
    assert report[sha]["status"] == "dropped" and "hash" in report[sha]["reason"]
    main_block = out["blocks"][0]
    assert main_block["counts"]["strong"] + main_block["counts"]["medium"] >= 4
    # a variant with a different onion still matches: no single required IOC
    r = report_for(out["rule_text"], artifact=LOCKBIT_LIKE,
                   intel=intel_for(out["rule_text"], artifact=LOCKBIT_LIKE))
    assert check(r, "robustness")["details"]["rules"][out["rule_name"]]["required_alone"] == []

def test_h_companion_ransom_note_rule():
    out = lockbit_build()
    assert out["companion"]["generated"] is True
    names = [b["name"] for b in out["blocks"]]
    assert names == [out["rule_name"], out["rule_name"] + "_RansomNote"]
    note = out["rule_text"].split("rule " + out["rule_name"] + "_RansomNote")[1]
    assert "uint16(0)" not in note and "filesize < 200KB" in note and "ascii wide" in note
    ok, msg = main.validate_yara(out["rule_text"])
    assert ok, msg
    r = report_for(out["rule_text"], artifact=LOCKBIT_LIKE,
                   intel=intel_for(out["rule_text"], artifact=LOCKBIT_LIKE))
    assert [x["label"] for x in r["rules"]] == ["main", "note"]   # validated separately
    assert all(x["checks"] for x in r["rules"])
    # no note evidence -> no companion
    assert build(["loader_zx81.exe", "zx-c2-update.top"], PE_ARTIFACT)["companion"]["generated"] is False

def test_i_confidence_is_calibrated_by_code():
    lvl, why = confidence.calibrate(n_strong_medium=5, ti_verified=2, benign_hits=0, static_ok=True)
    assert lvl == "medium" and "not tested in the Kali analysis lab" in why
    assert confidence.calibrate(n_strong_medium=5, ti_verified=2, benign_hits=0, static_ok=True,
                                siem_passed=True)[0] == "high"
    assert confidence.calibrate(n_strong_medium=5, ti_verified=0, benign_hits=0, static_ok=True,
                                siem_passed=True)[0] == "medium"
    assert confidence.calibrate(n_strong_medium=5, ti_verified=2, benign_hits=0,
                                static_ok=False)[0] == "low"
    # the model can't set it: a spec claiming "high" still gets the code's value
    out = lockbit_build()
    assert 'confidence = "medium"' in out["rule_text"] and 'confidence = "high"' not in out["rule_text"]

def test_j_meta_family_label_reference_and_detected_only():
    def assess_ti(strings):
        out = assess_simple(strings)
        for s, o in zip(strings, out):
            if s["value"].endswith("ykyd.onion"):
                o["ti"] = {"verdict": "verified_family", "checked": True, "families": ["LockBit"],
                           "sources": [{"provider": "otx", "reference": "https://otx.example/1"}]}
        return out
    out = lockbit_build(assess=assess_ti, references={
        "lockbitapt6vx57t3eeqjofwgcglmutr3a35nygvokja5uuccip4ykyd.onion": ["https://otx.example/1"],
        "d968a1fb4de606ef1126b5f226cbac768a6d4271e12ffab9eb91f54ea987ed94": ["https://bazaar.example/s"]})
    text = out["rule_text"]
    assert 'malware_family = "LockBit 2.0"' in text and "(LockBit 2.0)" in text
    assert 'reference = "https://otx.example/1 https://bazaar.example/s"' in text
    detected = {t["id"] for t in out["mitre"]}
    meta_ids = set()
    for line in text.splitlines():
        if "mitre_attack" in line:
            meta_ids |= set(line.split('"')[1].split(", "))
    assert meta_ids <= detected and not meta_ids & {t["id"] for t in out["observed"]}

# ── Part 2/3 through the API: generation, edits, approval ────────────────────
class FakeOllama:
    def __init__(self, reply):
        self.reply = reply
    async def __call__(self, model, system, prompt, schema=None):
        return self.reply, ""

INJ_SPEC = {"rule_name": "ZxLoader_Injector", "description": "test loader", "threat_level": "high",
            "rationale": "test", "target_family": "", "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": "a", "kind": "text", "value": "loader_zx81.exe"},
                        {"id": "b", "kind": "text", "value": "Global\\ZxMutex_9917"},
                        {"id": "c", "kind": "text", "value": "zx-c2-update.top"},
                        {"id": "d", "kind": "text", "value": "CreateRemoteThread"}]}
main._call_ollama = FakeOllama(json.dumps(INJ_SPEC))
client = TestClient(main.app)

def login(username):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A, B = login("alice3a"), login("bob3a")

def upload(headers=A, data=PE_ARTIFACT.encode()):
    r = client.post("/artifacts/upload", headers=headers, files={"file": ("report.txt", data)})
    assert r.status_code == 200, r.text
    return r.json()

def validations(rule_id):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT version, environment, status FROM rule_validations "
                        "WHERE rule_id=? ORDER BY id", (rule_id,)).fetchall()
    conn.close()
    return rows

def audit_actions(action):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) for r in rows]

def justifications(rule_id, headers=A, text="Checked by hand; acceptable for this rule."):
    rows = client.get(f"/rules/{rule_id}/validation", headers=headers).json()["checklist"]
    return {r["id"]: text for r in rows if r["status"] == "warn"}

def test_static_validation_runs_after_generation_and_after_edit():
    up = upload()
    rid = up["rule_id"]
    assert up["validation_status"] in ("pass", "warn")
    assert validations(rid) == [(1, "static", up["validation_status"])]
    v = client.get(f"/rules/{rid}/validation", headers=A).json()
    # the lab is off here: the two lab rows (no stored result) are left out
    assert v["version"] == 1 and v["stale"] is False and len(v["checklist"]) == 8
    assert v["lab_view"]["hidden"] == ["kali_lab", "ubuntu_siem"]
    rule = client.get(f"/artifacts/{up['artifact_id']}/rule", headers=A).json()
    assert rule["validation"]["id"] == v["id"]
    edited = client.get(f"/rules/{rid}/versions/1", headers=A).json()["rule_text"].replace(
        "and 2 of them", "and 3 of them")
    r = client.put(f"/rules/{rid}", headers=A, json={"rule_text": edited})
    assert r.status_code == 200, r.text
    assert [row[0] for row in validations(rid)] == [1, 2]
    assert client.get(f"/rules/{rid}/validation", headers=A).json()["version"] == 2

def test_approval_blocked_on_fail():
    weak = ('rule WeakOnly_Upload { strings: $a = "CreateRemoteThread" $b = "VirtualAllocEx" '
            '$c = "WriteProcessMemory" condition: any of them }')
    original = main.generate_yara_rule
    async def fake(filename, indicators, raw_text):
        return weak, "gemini:test-model"
    main.generate_yara_rule = fake
    try:
        rid = upload()["rule_id"]
    finally:
        main.generate_yara_rule = original
    v = client.get(f"/rules/{rid}/validation", headers=A).json()
    assert v["status"] == "fail"
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": True, "justifications": justifications(rid)})
    assert r.status_code == 400 and "automated review failed" in r.json()["detail"]
    assert "Condition strength" in r.json()["detail"]

def test_warn_needs_justification_and_it_is_audited():
    # a lab user (lab on, open to all): the lab rows are there and warn until run
    os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = "true", "all"
    try:
        _warn_needs_justification_and_it_is_audited()
    finally:
        os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = "false", "admin"

def _warn_needs_justification_and_it_is_audited():
    rid = upload()["rule_id"]
    warn_rows = justifications(rid)
    assert "ubuntu_siem" in warn_rows     # the lab row warns until it is run
    r = client.post(f"/rules/{rid}/approve", headers=A, json={"reviewed": True})
    assert r.status_code == 400 and "Justify" in r.json()["detail"]
    short = {k: "too short" for k in warn_rows}
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": True, "justifications": short})
    assert r.status_code == 400
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": False, "justifications": warn_rows})
    assert r.status_code == 400 and "reviewed" in r.json()["detail"]
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": True, "justifications": warn_rows})
    assert r.status_code == 200, r.text
    logged = audit_actions("rule_approve")[-1]
    assert logged["justifications"] == warn_rows and "ubuntu_siem" in logged["warnings"]
    snap = json.loads(sqlite3.connect(main.DB_PATH).execute(
        "SELECT checklist FROM yara_rules WHERE id=?", (rid,)).fetchone()[0])
    assert snap["format"] == "automated-v1" and snap["reviewed"] is True
    assert {r_["id"]: r_["justification"] for r_ in snap["rows"] if r_["status"] == "warn"} == warn_rows

def test_stale_validation_blocks_approval_and_revalidate_fixes_it():
    rid = upload()["rule_id"]
    conn = sqlite3.connect(main.DB_PATH)   # the rule changes without a new validation
    text = conn.execute("SELECT rule_text FROM yara_rules WHERE id=?", (rid,)).fetchone()[0]
    conn.execute("UPDATE yara_rules SET rule_text=? WHERE id=?",
                 (text.replace("and 2 of them", "and 3 of them"), rid))
    conn.commit()
    conn.close()
    assert client.get(f"/rules/{rid}/validation", headers=A).json()["stale"] is True
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": True, "justifications": justifications(rid)})
    assert r.status_code == 409 and "re-validate" in r.json()["detail"]
    r = client.post(f"/rules/{rid}/validate", headers=A)
    assert r.status_code == 200 and r.json()["stale"] is False
    assert audit_actions("rule_validate")[-1]["validation_id"] == r.json()["id"]
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": True, "justifications": justifications(rid)})
    assert r.status_code == 200, r.text

def test_old_checklist_format_still_displays():
    rid = upload()["rule_id"]
    old = {"Rule name is descriptive": True, "Rule compiles without errors": True}
    conn = sqlite3.connect(main.DB_PATH)
    conn.execute("UPDATE yara_rules SET status='approved', checklist=? WHERE id=?",
                 (json.dumps(old), rid))
    conn.commit()
    aid = conn.execute("SELECT artifact_id FROM yara_rules WHERE id=?", (rid,)).fetchone()[0]
    conn.close()
    r = client.get(f"/artifacts/{aid}/rule", headers=A)
    assert r.status_code == 200 and r.json()["rule"]["checklist"] == old

def test_other_user_gets_404_for_validation():
    rid = upload()["rule_id"]
    assert client.get(f"/rules/{rid}/validation", headers=B).status_code == 404
    assert client.post(f"/rules/{rid}/validate", headers=B).status_code == 404

def test_eval_temperature_and_repeat_stability():
    sys.path.insert(0, os.path.join(BACKEND, "eval"))
    saved_env, saved_temp = os.environ.get("DB_PATH"), main.LLM_TEMPERATURE
    import run_eval
    os.environ["DB_PATH"] = saved_env    # run_eval points it at its own temp DB
    assert run_eval.agreement(["a", "a", "b"]) == 2 / 3
    sig = run_eval.rule_signature(GOOD_RULE)
    assert sig == run_eval.rule_signature(GOOD_RULE.replace("$s_med_1", "$x"))   # ids ignored
    assert sig["condition"].startswith("uint16(0)")
    assert "CreateRemoteThread" in sig["strings"] and "CreateRemoteThread" not in sig["core_strings"]
    out = os.path.join(TMP, "eval_out")
    try:
        run_eval.main_cli(["--dry-run", "--configs", "template", "--repeat", "2", "--out", out])
        assert main.LLM_TEMPERATURE == 0.0          # the eval default
        summary = open(os.path.join(out, "summary.md"), encoding="utf-8").read()
        assert "temperature 0.0" in summary and "Stability over repeated runs" in summary
        assert "| template | **average** | | **100%** | **100%** | **100%** | **100%** |" in summary
        assert len(os.listdir(os.path.join(out, "rules"))) == 4   # 2 artifacts x 2 runs
        run_eval.main_cli(["--dry-run", "--configs", "template", "--temperature", "0.7",
                           "--out", out + "2"])
        assert main.LLM_TEMPERATURE == 0.7
        assert "Stability" not in open(os.path.join(out + "2", "summary.md"),
                                       encoding="utf-8").read()
    finally:
        main.LLM_TEMPERATURE = saved_temp
    assert main.LLM_TEMPERATURE == 0.2              # the app's own setting

if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_") and callable(f)]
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
