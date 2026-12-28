"""Tests for users without a test lab (validation/lab_view.py).

A lab the user can't use (LAB_ENABLED=false, or LAB_ACCESS=admin for an
analyst) and that has no stored result is left out of the checklist, is not
counted and needs no justification; one neutral note is shown instead and the
approval records that lab testing was not available. A stored result is still
shown, under a plain name, and FAIL / WARN keep their approval rules. Lab users
see exactly what they saw before. Run from backend/: python test_no_lab.py (or
pytest). Nothing here can connect anywhere: subprocess.run raises."""
import json, os, re, sqlite3, subprocess, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-no-lab-tests-0123456789abcdef",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "VALIDATE_RATE_LIMIT": "1000/minute",
    "LAB_ENABLED": "false", "LAB_ACCESS": "admin",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import main
from intel import attack
from validation import lab, lab_view
from validation.benign_scan import BenignCorpus
from fastapi.testclient import TestClient

def no_ssh(args, **kw):
    raise AssertionError("nothing may connect in these tests")
subprocess.run = no_ssh

attack._index_cache[attack.INDEX_PATH] = {"attack_version": "test", "software": {},
                                          "techniques": {}}
with open(os.path.join(BENIGN_DIR, "clean0.dll"), "wb") as f:
    f.write(b"MZ" + b"\0" * 100 + b"harmless text")
main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)

class FakeOllama:
    async def __call__(self, model, system, prompt, schema=None):
        return json.dumps({
            "rule_name": "ZxLoader_Injector", "description": "test loader",
            "threat_level": "high", "rationale": "test", "target_family": "",
            "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": "a", "kind": "text", "value": "loader_zx81.exe"},
                        {"id": "b", "kind": "text", "value": "Global\\ZxMutex_9917"},
                        {"id": "c", "kind": "text", "value": "zx-c2-update.top"},
                        {"id": "d", "kind": "text", "value": "CreateRemoteThread"}]}), ""
main._call_ollama = FakeOllama()
client = TestClient(main.app)
REPORT = (b"Sandbox report (synthetic). File type: PE32 executable\n"
          b"Process: loader_zx81.exe\nMutex: Global\\ZxMutex_9917\n"
          b"VirtualAllocEx, WriteProcessMemory, CreateRemoteThread into explorer.exe\n"
          b"GET http://zx-c2-update.top/gate.php\n")
JUST = "Checked by hand; acceptable for this rule."
LAB_ROWS = {"kali_lab", "ubuntu_siem"}
VM_WORDS = re.compile(r"Kali|Ubuntu|Wazuh|\bVMs?\b")

def login(username, admin=False):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    if admin:
        conn = sqlite3.connect(main.DB_PATH)
        conn.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
        conn.commit()
        conn.close()
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

ANALYST, ADMIN = login("ana_nolab"), login("adm_nolab", admin=True)

def set_lab(enabled, access="admin"):
    os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = enabled, access
    lab.reset()           # nothing known about reachability: never "unavailable"

def upload(headers):
    r = client.post("/artifacts/upload", headers=headers, files={"file": ("report.txt", REPORT)})
    assert r.status_code == 200, r.text
    return r.json()

def validation(rid, headers):
    r = client.get(f"/rules/{rid}/validation", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()

def rows_of(v):
    return {r["id"]: r for r in v["checklist"]}

def warn_justifications(v):
    return {r["id"]: JUST for r in v["checklist"] if r["status"] == "warn"}

def approve(rid, headers, justifications):
    return client.post(f"/rules/{rid}/approve", headers=headers,
                       json={"reviewed": True, "justifications": justifications})

def audits(action):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) for r in rows]

def store(rid, kind, status, reason):
    """A stored lab result for the rule's current text (as the lab would save it)."""
    conn = main.get_db()
    rule = conn.execute("SELECT * FROM yara_rules WHERE id=?", (rid,)).fetchone()
    if kind == "kali_lab":
        main.store_kali_lab_test(conn, rule, {
            "status": status, "reason": reason, "dataset_family": "ZxLoader",
            "metrics": {"tp": 8, "fn": 2, "n_positive": 10, "recall": 0.8, "precision": 1.0,
                        "fp_clean": 1 if status == "fail" else 0, "fp_other": 0,
                        "n_clean": 1500, "n_other": 120, "fpr_clean": 0.0, "fpr_other": 0.0}},
            None)
    else:
        main.store_siem_test(conn, rule, {
            "status": status, "reason": reason, "alerts": 1, "files": [
                {"kind": "match", "alerted": status != "fail", "expect_alert": True,
                 "direct_match": True, "agree": status != "fail", "latency_s": 9,
                 "fim_seen": True}]}, None)
    conn.commit()
    conn.close()
    # re-validate (static) so the checklist and the confidence include it
    r = client.post(f"/rules/{rid}/validate", headers=ANALYST if owner[rid] == "a" else ADMIN)
    assert r.status_code == 200, r.text

owner: dict = {}

def new_rule(headers=None) -> dict:
    headers = headers or ANALYST
    up = upload(headers)
    owner[up["rule_id"]] = "a" if headers is ANALYST else "admin"
    return up

def assert_plain(obj):
    text = json.dumps(obj)
    found = VM_WORDS.findall(text)
    assert not found, f"VM names shown to a user without a lab: {found}: " + \
        text[max(0, text.find(found[0]) - 150):text.find(found[0]) + 150]

# ── 1. lab off ───────────────────────────────────────────────────────────────
def test_lab_off_rows_left_out_with_a_neutral_note():
    set_lab("false")
    up = new_rule()
    v = validation(up["rule_id"], ANALYST)
    assert not LAB_ROWS & set(rows_of(v))
    assert len(v["checklist"]) == 8
    assert v["lab_view"]["note"] == lab_view.NOTE
    assert v["lab_view"]["note"] == ("This rule has not been tested on real malware. Test it "
                                     "in your own environment before relying on it.")
    assert v["lab_view"]["kali_lab"] == {"can_use": False, "shown": False,
                                         "name": "Malware sample test"}
    assert v["lab_view"]["ubuntu_siem"]["name"] == "SIEM test"
    # the overall status is the worst of the rows that are shown
    order = {"pass": 0, "info": 0, "warn": 1, "fail": 2}
    assert v["checklist_status"] == max((r["status"] for r in v["checklist"]),
                                        key=lambda s: order[s])
    assert v["report"]["checklist"] == v["checklist"]
    assert_plain(v)

def test_lab_off_approval_needs_no_lab_justification_and_is_recorded():
    set_lab("false")
    up = new_rule()
    rid = up["rule_id"]
    v = validation(rid, ANALYST)
    just = warn_justifications(v)
    assert not LAB_ROWS & set(just)
    r = approve(rid, ANALYST, just)
    assert r.status_code == 200, r.text
    logged = audits("rule_approve")[-1]
    assert logged["lab_testing"] == {"available": False,
                                     "not_available": ["kali_lab", "ubuntu_siem"],
                                     "rows_left_out": ["kali_lab", "ubuntu_siem"],
                                     "note": lab_view.NOTE}
    assert not LAB_ROWS & set(logged["warnings"]) and not LAB_ROWS & set(logged["justifications"])
    rule = client.get(f"/artifacts/{up['artifact_id']}/rule", headers=ANALYST).json()["rule"]
    snap = rule["checklist"]
    assert snap["lab_testing"]["available"] is False and snap["lab_testing"]["note"] == lab_view.NOTE
    assert not LAB_ROWS & {r["id"] for r in snap["rows"]}

def test_lab_off_admin_is_treated_the_same():
    set_lab("false")
    up = new_rule(ADMIN)
    v = validation(up["rule_id"], ADMIN)
    assert not LAB_ROWS & set(rows_of(v)) and v["lab_view"]["note"] == lab_view.NOTE

def test_confidence_is_not_raised_and_is_worded_plainly():
    set_lab("false")
    up = new_rule()
    v = validation(up["rule_id"], ANALYST)
    assert v["report"]["confidence"]["level"] != "high"
    # the stored level is the same one a lab user gets
    set_lab("true", "all")
    lab_v = validation(up["rule_id"], ANALYST)
    assert lab_v["report"]["confidence"]["level"] == v["report"]["confidence"]["level"]
    assert "Kali analysis lab" in lab_v["report"]["confidence"]["reason"]
    set_lab("false")
    assert "not tested on real malware" in v["report"]["confidence"]["reason"]
    intel = client.get(f"/rules/{up['rule_id']}/intel", headers=ANALYST).json()
    assert intel["confidence"] == lab_v["report"]["confidence"]["level"]
    assert_plain({k: intel[k] for k in ("confidence_reason", "fp_risk_reason")})
    rule = client.get(f"/artifacts/{up['artifact_id']}/rule", headers=ANALYST).json()
    assert_plain({k: rule["rule"][k] for k in ("confidence_reason", "fp_risk_reason")})
    assert_plain(rule["validation"])

# ── 2. lab on ────────────────────────────────────────────────────────────────
def test_lab_on_admin_sees_the_rows_as_before():
    set_lab("true", "admin")
    up = new_rule(ADMIN)
    v = validation(up["rule_id"], ADMIN)
    rows = rows_of(v)
    assert rows["kali_lab"]["label"] == "Tested in Environment 1: Kali analysis lab"
    assert rows["ubuntu_siem"]["label"] == "Tested in Environment 2: Ubuntu SIEM (Wazuh)"
    assert rows["kali_lab"]["status"] == "warn" and "not run yet" in rows["kali_lab"]["reason"]
    assert v["lab_view"]["note"] is None and v["lab_view"]["lab_user"] is True
    assert v["lab_view"]["kali_lab"]["name"] == "Environment 1: Kali analysis lab"
    assert len(v["checklist"]) == 10
    # same approval rules: the lab WARN rows need a justification
    just = warn_justifications(v)
    assert LAB_ROWS <= set(just)
    r = approve(up["rule_id"], ADMIN, {k: t for k, t in just.items() if k != "kali_lab"})
    assert r.status_code == 400 and "Tested in Environment 1: Kali analysis lab" in r.json()["detail"]
    r = approve(up["rule_id"], ADMIN, just)
    assert r.status_code == 200, r.text
    logged = audits("rule_approve")[-1]
    assert logged["lab_testing"]["available"] is True and logged["lab_testing"]["rows_left_out"] == []
    assert logged["justifications"]["kali_lab"] == JUST

def test_lab_on_for_admins_only_analyst_has_no_lab():
    set_lab("true", "admin")
    up = new_rule()
    v = validation(up["rule_id"], ANALYST)
    assert not LAB_ROWS & set(rows_of(v)) and v["lab_view"]["note"] == lab_view.NOTE
    assert_plain(v)
    r = approve(up["rule_id"], ANALYST, warn_justifications(v))
    assert r.status_code == 200, r.text

def test_lab_on_for_all_analyst_sees_the_rows():
    set_lab("true", "all")
    up = new_rule()
    v = validation(up["rule_id"], ANALYST)
    assert LAB_ROWS <= set(rows_of(v)) and v["lab_view"]["note"] is None
    assert rows_of(v)["kali_lab"]["label"] == "Tested in Environment 1: Kali analysis lab"
    set_lab("false")

def test_decided_per_lab():
    """One lab usable, the other not: only the unusable one is left out."""
    out = {"checklist": [{"id": "compiles", "label": "c", "status": "pass", "reason": "",
                          "details": []},
                         {"id": "kali_lab", "label": "Tested in Environment 1: Kali analysis lab",
                          "status": "warn", "reason": "not run yet", "details": []},
                         {"id": "ubuntu_siem", "label": "x", "status": "warn",
                          "reason": "not run yet", "details": []}],
           "report": {}, "kali_lab": None, "ubuntu_siem": None}
    from validation.static_validation import checklist_status
    v = lab_view.apply(out, {"kali_lab": True, "ubuntu_siem": False}, checklist_status)
    assert [r["id"] for r in v["checklist"]] == ["compiles", "kali_lab"]
    assert v["checklist"][1]["label"] == "Tested in Environment 1: Kali analysis lab"
    assert v["lab_view"]["hidden"] == ["ubuntu_siem"] and v["lab_view"]["note"] is None
    v = lab_view.apply(out, {"kali_lab": False, "ubuntu_siem": True}, checklist_status)
    assert [r["id"] for r in v["checklist"]] == ["compiles", "ubuntu_siem"]
    assert v["lab_view"]["note"] == lab_view.NOTE

# ── 3. stored results, shown to users without a lab ──────────────────────────
def test_stored_pass_is_shown_plainly_and_needs_nothing():
    set_lab("false")
    up = new_rule()
    rid = up["rule_id"]
    store(rid, "kali_lab", "pass", "recall 80% on the Kali dataset")
    v = validation(rid, ANALYST)
    rows = rows_of(v)
    assert rows["kali_lab"]["label"] == "Malware sample test"
    assert rows["kali_lab"]["status"] == "pass"
    assert rows["kali_lab"]["reason"] == "recall 80% on the test lab dataset"
    assert "ubuntu_siem" not in rows                       # no SIEM result: left out
    assert v["lab_view"]["note"] is None                   # it was tested on real malware
    assert v["lab_view"]["kali_lab"]["shown"] is True and v["kali_lab"]["status"] == "pass"
    assert_plain(v)
    r = approve(rid, ANALYST, warn_justifications(v))
    assert r.status_code == 200, r.text
    logged = audits("rule_approve")[-1]
    assert logged["lab_testing"]["rows_left_out"] == ["ubuntu_siem"]

def test_stored_warn_still_needs_a_justification():
    set_lab("false")
    rid = new_rule()["rule_id"]
    store(rid, "kali_lab", "warn", "recall 50%, below the minimum")
    v = validation(rid, ANALYST)
    row = rows_of(v)["kali_lab"]
    assert row["status"] == "warn" and row["label"] == "Malware sample test"
    just = warn_justifications(v)
    assert "kali_lab" in just
    r = approve(rid, ANALYST, {k: t for k, t in just.items() if k != "kali_lab"})
    assert r.status_code == 400 and "Malware sample test" in r.json()["detail"]
    assert "Kali" not in r.json()["detail"]
    r = approve(rid, ANALYST, just)
    assert r.status_code == 200, r.text
    assert audits("rule_approve")[-1]["justifications"]["kali_lab"] == JUST

def test_stored_fail_still_blocks_approval():
    set_lab("false")
    rid = new_rule()["rule_id"]
    store(rid, "kali_lab", "fail", "matches 1 clean file")
    v = validation(rid, ANALYST)
    assert rows_of(v)["kali_lab"]["status"] == "fail" and v["checklist_status"] == "fail"
    assert v["report"]["confidence"]["level"] == "low"
    assert v["report"]["confidence"]["reason"] == "Low: the malware sample test matched clean files."
    r = approve(rid, ANALYST, warn_justifications(v))
    assert r.status_code == 400 and "Malware sample test" in r.json()["detail"]

def test_stored_siem_results_pass_warn_fail():
    set_lab("false")
    for status in ("pass", "warn", "fail"):
        rid = new_rule()["rule_id"]
        store(rid, "ubuntu_siem", status,
              "1 expected alert(s) in Wazuh (level 12, group yara); Wazuh and the direct "
              "yara scan agree" if status == "pass" else
              "the match file did not match on the VM either" if status == "warn" else
              "no alert for the match file although the direct scan matched")
        v = validation(rid, ANALYST)
        rows = rows_of(v)
        assert rows["ubuntu_siem"]["label"] == "SIEM test"
        assert rows["ubuntu_siem"]["status"] == status
        assert "kali_lab" not in rows and v["lab_view"]["note"] == lab_view.NOTE
        assert_plain(v)
        just = warn_justifications(v)
        assert ("ubuntu_siem" in just) == (status == "warn")
        r = approve(rid, ANALYST, just)
        if status == "fail":
            assert r.status_code == 400 and "SIEM test" in r.json()["detail"]
            assert v["report"]["confidence"]["reason"] == "Low: the SIEM test failed."
        else:
            assert r.status_code == 200, r.text

def test_high_still_needs_a_passing_lab_test():
    from intel.confidence import calibrate
    best = dict(n_strong_medium=9, ti_verified=9, benign_hits=0, static_ok=True)
    assert calibrate(**best)[0] == "medium"
    assert calibrate(**best, kali_lab_status="pass")[0] == "high"
    assert calibrate(**best, siem_passed=True)[0] == "high"
    assert lab_view.plain(calibrate(**best)[1]) == (
        "Medium: static checks pass, but not tested on real malware.")

def test_plain_words():
    for text in ("Tested in Environment 1: Kali analysis lab",
                 "Low: the Environment 2 (Ubuntu SIEM) test failed.",
                 "the rule does not compile with YARA on Kali: x",
                 "Wazuh FIM never reported the clean file (inconclusive)",
                 "1 expected alert(s) in Wazuh (level 12, group yara); no alert on the 2 other "
                 "file(s); Wazuh and the direct yara scan agree",
                 "the match file did not match on the VM either"):
        assert not VM_WORDS.search(lab_view.plain(text)), lab_view.plain(text)
    assert lab_view.plain(None) is None

# ── runner ───────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_") and callable(f)]
    passed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
            passed += 1
        except Exception as e:
            import traceback
            traceback.print_exc()
            print(f"FAIL {name}: {e}")
        finally:
            set_lab("false")
    print(f"\n{passed}/{len(tests)} passed")
    sys.exit(0 if passed == len(tests) else 1)
