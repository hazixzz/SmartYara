"""Fixes after Phase 2D: trailing sentence punctuation in candidate strings,
and ATT&CK techniques when the ATT&CK data is not installed.
Run from backend/: python test_fixes_2d.py (no network)."""
import io, json, os, sys, tempfile
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from intel import attack, classify
from intel.candidates import extract_candidates
from validation import static_validation
import rule_builder as rb

def values(cands):
    return {c["value"] for c in cands}

# ── 1. trailing punctuation ──────────────────────────────────────────────────
def test_mutex_with_a_trailing_period_comma_or_parenthesis():
    for text in ("The loader creates the mutex Global\\QPine_Init_5521.",
                 "Mutexes: Global\\QPine_Init_5521, Local\\Other_Mtx_77; then it sleeps.",
                 "(mutex Global\\QPine_Init_5521)"):
        got = values(extract_candidates(text, []))
        assert "Global\\QPine_Init_5521" in got, (text, got)
        assert not any(v.startswith("Global\\QPine_Init_5521") and v != "Global\\QPine_Init_5521"
                       for v in got), got
    assert "Local\\Other_Mtx_77" in values(extract_candidates(
        "Mutexes: Global\\QPine_Init_5521, Local\\Other_Mtx_77; then", []))

def test_file_guid_path_and_url_indicators_are_trimmed():
    text = ("It drops evil_drop77.exe). CLSID {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}. "
            "Extension .lockbyte, renamed to *.qpine.")
    got = values(extract_candidates(text, [
        {"type": "file_path", "value": "C:\\ProgramData\\zx\\zxsvc77.exe."},
        {"type": "url", "value": "http://cdn-sync-check.top/gate.php."}]))
    for want in ("evil_drop77.exe", "{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}",
                 "C:\\ProgramData\\zx\\zxsvc77.exe", "http://cdn-sync-check.top/gate.php",
                 ".lockbyte", ".qpine"):
        assert want in got, (want, got)
    assert not any(v.endswith(("exe.", "exe)", "php.", "}.", ",")) for v in got), got

def test_the_nlp_value_is_preferred():
    text = "The loader creates the mutex Global\\QPine_Init_5521."
    nlp = [{"type": "mutex", "value": "Global\\QPine_Init_5521", "found_by": "nlp",
            "context": "malicious"}]
    cands = [c for c in extract_candidates(text, nlp) if "QPine" in c["value"]]
    assert len(cands) == 1
    assert cands[0]["value"] == "Global\\QPine_Init_5521" and cands[0]["source"] == "indicator"
    assert cands[0]["context"] == "malicious"

def test_ransom_note_sentences_keep_their_punctuation():
    text = '"All your files have been encrypted, pay in bitcoin to recover your data."'
    got = values(extract_candidates(text, []))
    assert "All your files have been encrypted, pay in bitcoin to recover your data." in got

def test_the_rule_never_gets_the_period():
    text = "The loader creates the mutex Global\\QPine_Init_5521.\nIt drops qpine_drop77.exe.\n"
    spec = {"rule_name": "Q", "description": "t", "threat_level": "high", "rationale": "t",
            "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": "a", "kind": "text", "value": "qpine_drop77.exe"},
                        {"id": "b", "kind": "text", "value": "Global\\QPine_Init_5521"}]}
    def assess(strings):
        return [{"kind": classify.classify_string(s["value"]), "ti": None, "benign_hits": 0,
                 "files": 20} for s in strings]
    built = rb.build_rule(spec, [], text, fallback_name="t.txt", policy="tiered", assess=assess,
                          map_mitre=lambda s, f: {"techniques": [], "family_software": None,
                                                  "notes": []},
                          tier_options=dict(candidates=extract_candidates(text, []),
                                            map_observed=lambda ids, f: {"techniques": [],
                                                                         "notes": []}))
    assert 'QPine_Init_5521."' not in built["rule_text"]
    assert "QPine_Init_5521" in built["rule_text"]

def test_shared_trim_matches_the_nlp_stage():
    from nlp import patterns
    assert patterns._trim is classify.trim_sentence_punct
    assert classify.trim_sentence_punct("{AB}.") == "{AB}"
    assert classify.trim_sentence_punct("C:\\Program Files (x86)") == "C:\\Program Files (x86)"

# ── 2. ATT&CK data missing ───────────────────────────────────────────────────
RUN_KEY = [{"id": "s1", "value": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd",
            "kind": "registry_key"},
           {"id": "s2", "value": "CreateRemoteThread", "kind": "api_name"}]

def ids(mapping):
    return {t["id"] for t in mapping["techniques"]}

def test_missing_data_keeps_techniques_unverified():
    attack._missing_logged[0] = False
    out = io.StringIO()
    with redirect_stdout(out):
        m = attack.mitre_mapping(RUN_KEY, index_path=os.path.join(tempfile.mkdtemp(), "none.json"))
        attack.mitre_mapping(RUN_KEY, index_path=os.path.join(tempfile.mkdtemp(), "none.json"))
    assert {"T1547.001", "T1055"} <= ids(m)
    for t in m["techniques"]:
        assert t["validated"] is False and t["verification"] == attack.UNVERIFIED
    assert any("python intel/update_attack.py" in n for n in m["notes"])
    assert out.getvalue().count("ATT&CK data not installed") == 1          # logged once

def test_broken_or_empty_data_counts_as_not_installed():
    broken = os.path.join(tempfile.mkdtemp(), "attack_index.json")
    with open(broken, "w") as f:
        f.write("{half a download")
    with redirect_stdout(io.StringIO()):
        assert "T1547.001" in ids(attack.mitre_mapping(RUN_KEY, index_path=broken))
        empty = {"attack_version": "x", "software": {}, "techniques": {}}
        assert "T1547.001" in ids(attack.mitre_mapping(RUN_KEY, index=empty))

def test_ids_are_dropped_only_against_real_data():
    index = {"attack_version": "test", "software": {}, "techniques": {
        "T1055": {"name": "Process Injection", "tactics": ["defense-evasion"], "revoked": False,
                  "deprecated": False, "url": "u"},
        "T1547.001": {"name": "Run Keys", "tactics": [], "revoked": True, "deprecated": False}}}
    m = attack.mitre_mapping(RUN_KEY, index=index)
    assert ids(m) == {"T1055"} and m["techniques"][0]["validated"] is True
    assert any("dropped T1547.001: revoked" in n for n in m["notes"])
    index["techniques"].pop("T1547.001")
    m = attack.mitre_mapping(RUN_KEY, index=index)
    assert any("dropped T1547.001: not an ATT&CK Enterprise technique" in n for n in m["notes"])

def test_static_validation_warns_with_the_install_command():
    with redirect_stdout(io.StringIO()):
        m = attack.mitre_mapping(RUN_KEY, index_path="no-such-index.json")
    row = static_validation._attack_mapping({"mitre": m["techniques"], "observed": []})
    assert row["status"] == "warn"
    assert "ATT&CK data not installed" in row["reason"] and "T1547.001" in row["reason"]
    assert "python intel/update_attack.py" in row["reason"]
    # only observed techniques (none in the rule): still a warning, not a pass
    row = static_validation._attack_mapping({"mitre": [], "observed": m["techniques"]})
    assert row["status"] == "warn" and "update_attack.py" in row["reason"]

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
