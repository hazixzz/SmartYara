"""Tests for the rename: static validation vs Environment 1 (Kali analysis lab)
and Environment 2 (Ubuntu SIEM). The DB migration, reading rows stored under
the old names, and the deprecated API aliases. Run from backend/:
python test_rename.py (or pytest). The lab is off: nothing connects to Kali."""
import json, os, sqlite3, subprocess, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-rename-tests-0123456789abcdef",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "VALIDATE_RATE_LIMIT": "1000/minute",
    "KALI_HOST": "10.77.66.55", "LAB_SUBNET": "10.77.66.0/24",
    "LAB_ENABLED": "false", "LAB_ACCESS": "admin",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import main
from intel import attack
from validation import environments as envs, lab, static_validation
from validation.benign_scan import BenignCorpus
from fastapi.testclient import TestClient

def no_ssh(args, **kw):
    raise AssertionError(f"nothing may connect here: {args[:1]}")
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

def login(username):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A = login("alice_rename")

def new_rule() -> dict:
    r = client.post("/artifacts/upload", headers=A, files={"file": ("report.txt", REPORT)})
    assert r.status_code == 200, r.text
    return r.json()

def db():
    return sqlite3.connect(main.DB_PATH)

def environments(rid=None) -> list:
    conn = db()
    q = "SELECT environment FROM rule_validations" + (" WHERE rule_id=?" if rid else "")
    out = [r[0] for r in conn.execute(q + " ORDER BY id", (rid,) if rid else ())]
    conn.close()
    return out

def audits(action):
    conn = db()
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) for r in rows]

OLD_ROWS = [
    {"id": "compiles", "label": "Rule compiles (yara-python + YARA-X)", "status": "pass",
     "reason": "ok", "details": []},
    {"id": "dataset", "label": "Tested on labelled dataset", "status": "warn",
     "reason": "not run yet (Re-test on the labelled dataset in the Kali lab)", "details": []},
    {"id": "siem_lab", "label": "Tested in SIEM lab (Ubuntu + Kali)", "status": "warn",
     "reason": "not run yet (Environment 2, Phase 3B)", "details": []},
]

def make_old(rid: int):
    """Turn the rule's rows into what a database from before the rename holds."""
    conn = db()
    vid, report = conn.execute("SELECT id, report FROM rule_validations WHERE rule_id=? "
                               "ORDER BY id DESC LIMIT 1", (rid,)).fetchone()
    report = json.loads(report)
    report.update(environment="env1", checklist=OLD_ROWS)
    conn.execute("UPDATE rule_validations SET environment='env1', status='warn', report=? "
                 "WHERE id=?", (json.dumps(report), vid))
    rule_text, version = conn.execute("SELECT rule_text, current_version FROM yara_rules "
                                      "WHERE id=?", (rid,)).fetchone()
    conn.execute("INSERT INTO rule_validations (rule_id, version, environment, status, report, "
                 "rule_hash) VALUES (?,?,?,?,?,?)",
                 (rid, version, "dataset", "pass",
                  json.dumps({"environment": "dataset", "status": "pass", "reason": "recall 80%",
                              "dataset_family": "ZxLoader", "metrics": {"recall": 0.8}}),
                  main.rule_hash(rule_text)))
    conn.commit()
    conn.close()

def lab_user(fn):
    """Run a test as a lab user (lab on, open to all): the lab rows are shown
    with their full names. Nothing connects: the lab is never checked here."""
    def run():
        os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = "true", "all"
        try:
            fn()
        finally:
            os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = "false", "admin"
    run.__name__ = fn.__name__
    return run

# ── names ────────────────────────────────────────────────────────────────────
def test_environment_names():
    assert envs.NAMES == {"static": "Static validation",
                          "kali-lab": "Environment 1: Kali analysis lab",
                          "ubuntu-siem": "Environment 2: Ubuntu SIEM (Wazuh)"}
    assert envs.UBUNTU_SIEM not in envs.RUNNABLE                  # Phase 3B, not run yet
    assert envs.canonical("env1") == "static" and envs.canonical("dataset") == "kali-lab"
    assert envs.canonical("kali-lab") == "kali-lab" and envs.canonical(None) is None
    ids = [r["id"] for r in static_validation.checklist_rows({"checks": []})]
    assert ids[-2:] == ["kali_lab", "ubuntu_siem"]
    siem = static_validation.checklist_rows({"checks": []})[-1]
    assert siem["label"] == "Tested in Environment 2: Ubuntu SIEM (Wazuh)"
    assert siem["status"] == "warn" and "not run yet" in siem["reason"]

# ── the DB migration ─────────────────────────────────────────────────────────
def test_migration_converts_old_values_and_running_it_twice_is_safe():
    rid = new_rule()["rule_id"]
    make_old(rid)
    conn = db()
    conn.execute("INSERT INTO rule_validations (rule_id, version, environment, status, report, "
                 "rule_hash) VALUES (?,1,'ubuntu-siem','pass','{}','x')", (rid,))
    conn.commit()
    audit_before = conn.execute("SELECT * FROM audit_logs ORDER BY id").fetchall()
    conn.close()
    assert environments(rid)[-3:] == ["env1", "dataset", "ubuntu-siem"]
    conn = main.get_db()
    assert main.migrate_environment_names(conn) == {"env1": 1, "dataset": 1}
    conn.commit()
    assert main.migrate_environment_names(conn) == {}            # second run: nothing left
    conn.close()
    assert environments(rid)[-3:] == ["static", "kali-lab", "ubuntu-siem"]
    main.init_db()                                               # on startup, again and again
    main.init_db()
    assert not {"env1", "dataset"} & set(environments())
    conn = db()                                                  # audit log: append-only, untouched
    assert conn.execute("SELECT * FROM audit_logs ORDER BY id").fetchall() == audit_before
    conn.close()

@lab_user
def test_rows_under_old_names_are_read_with_new_names():
    up = new_rule()
    rid = up["rule_id"]
    make_old(rid)                                     # not migrated yet: read anyway
    v = client.get(f"/rules/{rid}/validation", headers=A).json()
    assert v["environment"] == "static" and v["report"]["environment"] == "static"
    rows = {r["id"]: r for r in v["checklist"]}
    assert "dataset" not in rows and "siem_lab" not in rows
    assert rows["kali_lab"]["label"] == "Tested in Environment 1: Kali analysis lab"
    assert rows["ubuntu_siem"]["label"] == "Tested in Environment 2: Ubuntu SIEM (Wazuh)"
    assert v["kali_lab"]["status"] == "pass" and v["kali_lab"]["metrics"]["recall"] == 0.8
    assert "dataset" not in v                                     # the response key is kali_lab
    # with the lab known to be unavailable, the old "not run yet" text is replaced too
    conn = db()
    conn.execute("DELETE FROM rule_validations WHERE rule_id=? AND environment='dataset'", (rid,))
    conn.commit()
    conn.close()
    lab.remember(False, "unreachable")
    try:
        v = client.get(f"/rules/{rid}/validation", headers=A).json()
        row = next(r for r in v["checklist"] if r["id"] == "kali_lab")
        assert row["reason"] == lab.MSG_ROW_UNAVAILABLE
    finally:
        lab.reset()

# ── the deprecated API aliases ───────────────────────────────────────────────
def test_environment_query_accepts_the_deprecated_names():
    rid = new_rule()["rule_id"]
    r = client.post(f"/rules/{rid}/validate?environment=env1", headers=A)    # -> static
    assert r.status_code == 200 and r.json()["environment"] == "static"
    assert environments(rid)[-1] == "static" and audits("rule_validate")[-1]["environment"] == "static"
    r = client.post(f"/rules/{rid}/validate?environment=static", headers=A)
    assert r.status_code == 200
    r = client.post(f"/rules/{rid}/validate", headers=A)                      # default: static
    assert r.status_code == 200 and environments(rid)[-1] == "static"
    for name in ("dataset", "kali-lab"):                                       # lab is off
        r = client.post(f"/rules/{rid}/validate?environment={name}", headers=A)
        assert r.status_code == 403, r.text
        assert audits("lab_denied")[-1]["environment"] == "kali-lab"
    r = client.post(f"/rules/{rid}/validate?environment=ubuntu-siem", headers=A)
    assert r.status_code == 400 and "not run from here" in r.json()["detail"]   # Phase 3B: deploy
    r = client.post(f"/rules/{rid}/validate?environment=wazuh", headers=A)
    assert r.status_code == 400 and "static or kali-lab" in r.json()["detail"]

@lab_user
def test_approval_accepts_the_deprecated_row_ids():
    rid = new_rule()["rule_id"]
    rows = client.get(f"/rules/{rid}/validation", headers=A).json()["checklist"]
    warn = {r["id"] for r in rows if r["status"] == "warn"}
    assert {"kali_lab", "ubuntu_siem"} <= warn
    old = {("dataset" if k == "kali_lab" else "siem_lab" if k == "ubuntu_siem" else k): JUST
           for k in warn}
    r = client.post(f"/rules/{rid}/approve", headers=A, json={"reviewed": True,
                                                              "justifications": old})
    assert r.status_code == 200, r.text
    logged = audits("rule_approve")[-1]
    assert set(logged["justifications"]) == warn and "dataset" not in logged["justifications"]

def test_an_old_approval_snapshot_shows_new_row_names():
    up = new_rule()
    snap = {"format": "automated-v1", "reviewed": True, "validation_id": 1,
            "rows": [dict(r, justification=JUST) for r in OLD_ROWS]}
    conn = db()
    conn.execute("UPDATE yara_rules SET status='approved', checklist=? WHERE id=?",
                 (json.dumps(snap), up["rule_id"]))
    conn.commit()
    conn.close()
    rule = client.get(f"/artifacts/{up['artifact_id']}/rule", headers=A).json()["rule"]
    ids = [r["id"] for r in rule["checklist"]["rows"]]
    assert ids == ["compiles", "kali_lab", "ubuntu_siem"]
    assert rule["checklist"]["rows"][1]["justification"] == JUST

# ── evaluation outputs saved before the rename ───────────────────────────────
def test_old_eval_rows_still_load():
    sys.path.insert(0, os.path.join(BACKEND, "eval", "dataset"))
    sys.path.insert(0, os.path.join(BACKEND, "eval"))
    import dataset_lib as dl
    import run_dataset_eval as rde
    old = {"family": "A", "compiled": "True", "env1_status": "fail", "env1_fails": "condition",
           "env1_status_before": "warn"}
    new = dl.upgrade_row(old)
    assert new == {"family": "A", "compiled": "True", "static_status": "fail",
                   "static_fails": "condition", "static_status_before": "warn"}
    assert rde.is_blocked(new) and rde.is_blocked(old)          # either spelling blocks
    assert dl.upgrade_row({"static_status": "pass", "env1_status": "fail"})["static_status"] == "pass"
    assert "static_status" in rde.RESULT_COLUMNS and "env1_status" not in rde.RESULT_COLUMNS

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
