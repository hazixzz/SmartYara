"""Phase 3B tests: Environment 2: Ubuntu SIEM (Wazuh).
Run from backend/: python test_phase3b.py. SSH and the Wazuh indexer are
faked (subprocess.run is replaced and the indexer answers come from a fake),
so nothing here can connect to a VM."""
import json, os, sqlite3, subprocess, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
SUBNET, KALI_IP, SIEM_IP = "10.77.66.0/24", "10.77.66.30", "10.77.66.10"
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-phase3b-tests-0123456789abcdef",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "VALIDATE_RATE_LIMIT": "1000/minute",
    "KALI_HOST": KALI_IP, "KALI_USER": "kaliuser", "KALI_SSH_KEY": "C:/keys/lab_key",
    "LAB_SUBNET": SUBNET, "UBUNTU_HOST": SIEM_IP, "UBUNTU_USER": "siemuser",
    "WAZUH_INDEXER_USER": "indexer-user", "WAZUH_INDEXER_PASSWORD": "S3cret-Indexer-PW",
    "LAB_ENABLED": "true", "LAB_ACCESS": "all",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import main
from intel import attack, confidence
from validation import kali, lab, static_validation, ubuntu_siem as us
from validation.benign_scan import BenignCorpus
from yara_safe import INCLUDE_MESSAGE, safe_compile
from fastapi.testclient import TestClient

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

RULE = r'''rule Test_Family_Artifact {
    meta:
        description = "test"
    strings:
        $a = "alpha_marker_7781.exe" ascii wide
        $b = "Global\\BetaMutex_55" ascii
        $c = "gamma-c2-update.top" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
'''

# ── fake SSH: every command is recorded, none is run ─────────────────────────
SSH: list = []
ANSWER = {"now": (0, b"ok\n", b"")}
TIMEOUT = (255, b"", f"ssh: connect to host {SIEM_IP} port 22: Connection timed out".encode())

def fake_run(args, **kw):
    SSH.append({"args": args, "stdin": kw.get("input")})
    code, out, err = ANSWER["now"]
    return subprocess.CompletedProcess(args, code, out, err)
subprocess.run = fake_run

def db():
    conn = sqlite3.connect(main.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def audits(action):
    conn = db()
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) if r[0] else {} for r in rows]

def login(username, admin=False):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    if admin:
        conn = db()
        conn.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
        conn.commit()
        conn.close()
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A, B, ADMIN = login("alice_siem"), login("bob_siem"), login("root_siem", admin=True)

def new_rule(headers=A, approved=True, text=None):
    r = client.post("/artifacts/upload", headers=headers, files={"file": ("r.txt", REPORT)})
    assert r.status_code == 200, r.text
    rid = r.json()["rule_id"]
    conn = db()
    if text:
        conn.execute("UPDATE yara_rules SET rule_text=? WHERE id=?", (text, rid))
    if approved:
        conn.execute("UPDATE yara_rules SET status='approved' WHERE id=?", (rid,))
    conn.commit()
    conn.close()
    return rid

def setup(enabled="true", access="all", answer=(0, b"ok\n", b"")):
    os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = enabled, access
    ANSWER["now"] = answer
    SSH.clear()
    lab.reset()

def fake_result(status="pass", alerted_near=False):
    files = [{"kind": "match", "expect_alert": True, "alerted": True, "latency_s": 1.4,
              "alert_ids": ["id-1"], "direct_match": True, "agree": True, "fim_seen": True},
             {"kind": "near_miss", "expect_alert": False, "alerted": alerted_near,
              "latency_s": None, "alert_ids": [], "direct_match": False,
              "agree": not alerted_near, "fim_seen": True},
             {"kind": "clean", "expect_alert": False, "alerted": False, "latency_s": None,
              "alert_ids": [], "direct_match": False, "agree": True, "fim_seen": True}]
    st, reason = us.score(files)
    assert st == status, (st, reason)
    return {"environment": "ubuntu-siem", "status": st, "reason": reason,
            "rule_file": "x.yar", "rule_sha256": "0" * 64, "main_rule": "ZxLoader_Injector",
            "rule_names": ["ZxLoader_Injector"], "files": files,
            "agreement": all(f["agree"] for f in files),
            "alerts": sum(len(f["alert_ids"]) for f in files), "latency_s": {"min": 1.4, "max": 1.4}}

class MockSiem:
    """Replaces ubuntu_siem.deploy / test_rule for the endpoint tests."""
    def __init__(self, result=None, error=None):
        self.result, self.error, self.calls = result or fake_result(), error, []
    def __enter__(self):
        self.saved = (us.deploy, us.test_rule)
        def deploy(cfg, add, remove=(), dry_run=False):
            self.calls.append(("deploy", add))
            if self.error:
                raise self.error
            return {"rules": {a["file"]: {"sha256": us.sha256(a["text"])} for a in add}}
        def test_rule(cfg, text, rule_file, label, **kw):
            self.calls.append(("test", rule_file))
            return self.result
        us.deploy, us.test_rule = deploy, test_rule
        return self
    def __exit__(self, *a):
        us.deploy, us.test_rule = self.saved

def deploy(rid, headers=A):
    return client.post(f"/rules/{rid}/deploy", headers=headers)

def siem_row(rid, headers=A):
    v = client.get(f"/rules/{rid}/validation", headers=headers).json()
    return next(r for r in v["checklist"] if r["id"] == "ubuntu_siem"), v

# ── deploy endpoint: approval, ownership, lab switch, audit ──────────────────
def test_deploy_requires_an_approved_rule():
    setup()
    rid = new_rule(approved=False)
    with MockSiem() as m:
        r = deploy(rid)
    assert r.status_code == 409 and "approved" in r.json()["detail"]
    assert m.calls == [] and SSH == []

def test_deploy_requires_ownership_but_admins_may():
    setup()
    rid = new_rule(A)
    with MockSiem() as m:
        assert deploy(rid, B).status_code == 404
        assert m.calls == []
        r = deploy(rid, ADMIN)
    assert r.status_code == 200, r.text
    assert [c[0] for c in m.calls] == ["deploy", "test"]

def test_deploy_respects_the_lab_switch_and_is_audited():
    rid = new_rule()
    for enabled, access, who in (("false", "all", A), ("true", "admin", A)):
        setup(enabled, access)
        before = len(audits("lab_denied"))
        with MockSiem() as m:
            r = deploy(rid, who)
        assert r.status_code == 403 and m.calls == [] and SSH == []
        denied = audits("lab_denied")
        assert len(denied) == before + 1 and denied[-1]["environment"] == "ubuntu-siem"
    setup("true", "admin")
    with MockSiem():
        assert deploy(rid, ADMIN).status_code == 200
    setup()
    with MockSiem():
        r = deploy(rid)
    assert r.status_code == 200
    entry = audits("rule_deploy")[-1]
    assert entry["environment"] == "ubuntu-siem" and entry["status"] == "pass"
    assert entry["files"][0]["alert_ids"] == ["id-1"] and entry["rule_file"] == f"smartyara_rule_{rid}.yar"

def test_results_are_stored_under_ubuntu_siem():
    setup()
    rid = new_rule()
    with MockSiem():
        r = deploy(rid)
    assert r.status_code == 200 and r.json()["ubuntu_siem"]["status"] == "pass"
    conn = db()
    envs_ = [x["environment"] for x in conn.execute(
        "SELECT environment FROM rule_validations WHERE rule_id=?", (rid,))]
    conn.close()
    assert "ubuntu-siem" in envs_ and "static" in envs_

# ── checklist row pass / warn / fail, confidence ────────────────────────────
def test_checklist_row_pass_warn_fail():
    setup()
    rid = new_rule()
    row, v = siem_row(rid)
    assert row["status"] == "warn" and "not run yet" in row["reason"]   # not run
    with MockSiem():
        deploy(rid)
    row, v = siem_row(rid)
    assert row["status"] == "pass" and v["ubuntu_siem"]["files"][0]["alerted"] is True
    with MockSiem(result=fake_result("fail", alerted_near=True)):
        deploy(rid)
    row, v = siem_row(rid)
    assert row["status"] == "fail" and "near-miss" in row["reason"]
    assert v["report"]["confidence"]["level"] == "low"

def test_checklist_row_warns_when_the_lab_is_unavailable():
    setup()
    rid = new_rule()
    with MockSiem(error=us.SiemUnreachable("connect to host 10.77.66.10 timed out")):
        assert deploy(rid).status_code == 503
    row, _ = siem_row(rid)
    assert row["status"] == "warn" and row["reason"] == lab.MSG_ROW_UNAVAILABLE

def test_score_rules():
    ok = fake_result()["files"]
    assert us.score(ok)[0] == "pass"
    assert us.score([dict(ok[0], alerted=False, alert_ids=[])])[0] == "fail"   # direct matched
    assert us.score([dict(ok[2], alerted=True)])[0] == "fail"                  # clean alerted
    other = dict(ok[2], kind="real_other", alerted=True, expect_alert=False)
    assert us.score([other])[0] == "fail" and "real-other" in us.score([other])[1]
    target = dict(ok[2], kind="real_target", expect_alert=None)    # packed: no match, no alert
    assert us.score([ok[0], target])[0] == "pass"
    assert us.score([dict(ok[2], fim_seen=False)])[0] == "warn"     # inconclusive

def test_confidence_counts_a_passing_siem_test_like_env1():
    full = dict(n_strong_medium=3, ti_verified=1, benign_hits=0, static_ok=True)
    assert confidence.calibrate(**full)[0] == "medium"
    assert confidence.calibrate(**full, siem_passed=True)[0] == "high"
    assert confidence.calibrate(**full, kali_lab_status="pass")[0] == "high"
    assert confidence.calibrate(**full, siem_passed=False, kali_lab_status="pass")[0] == "low"

# ── safety ──────────────────────────────────────────────────────────────────
def test_include_rules_are_refused():
    setup()
    inc = 'include "/etc/passwd"\n' + RULE
    try:
        us.check_rule_text(inc)
        assert False
    except ValueError as e:
        assert str(e) == INCLUDE_MESSAGE
    try:
        us.deploy(us.SiemConfig.from_env(), [{"file": "x.yar", "text": inc}])
        assert False
    except ValueError:
        pass
    assert SSH == []                                   # refused before any SSH
    rid = new_rule(text=inc)
    with MockSiem() as m:
        r = deploy(rid)
    assert r.status_code == 422 and m.calls == []

def test_subnet_check_before_touching_test_files():
    setup()
    for host in ("192.168.1.10", "ubuntu.local"):
        cfg = us.SiemConfig.from_env()
        cfg.host = host
        try:
            us.drop_and_observe(cfg, "x.yar", ["R"], {"kind": "match", "data": b"MZ"}, "t")
            assert False
        except kali.LabSafetyError:
            pass
    assert SSH == []
    kcfg = kali.LabConfig.from_env()
    kcfg.host = "8.8.8.8"
    place = us.kali_placer(us.SiemConfig.from_env(), kcfg, "a" * 64)
    try:
        place("/var/yara-test/x.bin")
        assert False
    except kali.LabSafetyError:
        pass
    assert SSH == []

def test_match_file_matches_and_near_miss_does_not():
    built = us.make_test_files(RULE)
    rules = safe_compile(source=RULE)
    by = {f["kind"]: f for f in built["files"]}
    assert [m.rule for m in rules.match(data=by["match"]["data"])] == ["Test_Family_Artifact"]
    assert rules.match(data=by["near_miss"]["data"]) == []
    assert rules.match(data=by["clean"]["data"]) == []
    assert by["match"]["expect_alert"] and not by["near_miss"]["expect_alert"]
    for f in built["files"]:                           # headers only, no code
        assert f["data"][:2] == b"MZ" and len(f["data"]) < 4096

# ── drop + observe with a fake VM and a fake indexer ─────────────────────────
class FakeVM:
    def __init__(self, direct="", alert=True):
        self.cmds, self.direct, self.alert = [], direct, alert
    def run(self, cfg, command, stdin=None, timeout=120):
        kali.check_target(cfg.host, cfg.subnet)
        self.cmds.append((command, stdin))
        out = b""
        if "date +%s.%N" in command:
            out = b"1765500000.000\n"
        elif command.startswith("yara "):
            out = self.direct.encode()
        return subprocess.CompletedProcess(command, 0, out, b"")
    def alerts(self, cfg, path):
        yara_ = ([{"alert_id": "AL1", "yara_rule": "Test_Family_Artifact", "sha256": None,
                   "timestamp": "2025-12-12T00:40:01.400+0000", "agent": "000", "level": 12}]
                 if self.alert else [])
        return {"yara": yara_, "fim": True}

def with_vm(vm, fn):
    saved = (us.run, us.alerts_for_path)
    us.run, us.alerts_for_path = vm.run, vm.alerts
    try:
        return fn()
    finally:
        us.run, us.alerts_for_path = saved

def test_drop_and_observe_records_alert_latency_and_agreement():
    setup()
    item = {"kind": "match", "data": b"MZ test", "expect_alert": True}
    vm = FakeVM(direct="Test_Family_Artifact /var/yara-test/x\n")
    r = with_vm(vm, lambda: us.drop_and_observe(us.SiemConfig.from_env(), "r.yar",
                                                ["Test_Family_Artifact"], item, "t",
                                                settle=0, sleep=lambda s: None))
    assert r["alerted"] and r["alert_ids"] == ["AL1"] and r["direct_match"] and r["agree"]
    assert r["latency_s"] == 1.4 and r["level"] == 12
    assert vm.cmds[-1][0].startswith("rm -f /var/yara-test/")      # always deleted
    vm2 = FakeVM(direct="", alert=False)
    r2 = with_vm(vm2, lambda: us.drop_and_observe(us.SiemConfig.from_env(), "r.yar",
                                                  ["Test_Family_Artifact"],
                                                  dict(item, kind="near_miss", expect_alert=False),
                                                  "t", settle=0, sleep=lambda s: None))
    assert not r2["alerted"] and r2["agree"] and r2["latency_s"] is None
    assert vm2.cmds[-1][0].startswith("rm -f ")

def test_indexer_password_never_on_a_command_line():
    setup(answer=(0, json.dumps({"hits": {"hits": []}}).encode(), b""))
    us.alerts_for_path(us.SiemConfig.from_env(), "/var/yara-test/x")
    curl = [c for c in SSH if "curl" in c["args"][-1]]
    assert curl and all("S3cret-Indexer-PW" not in " ".join(c["args"]) for c in SSH)
    assert b"S3cret-Indexer-PW" in curl[0]["stdin"] and "--cacert" in curl[0]["args"][-1]

def test_real_samples_go_kali_to_ubuntu_directly():
    setup(answer=(0, b"1234 1765500000.5\n", b""))
    cfg, kcfg = us.SiemConfig.from_env(), kali.LabConfig.from_env()
    sha = "b" * 64
    assert us.kali_placer(cfg, kcfg, sha)("/var/yara-test/s.bin") == (sha, 1234, 1765500000.5)
    hosts = [c["args"][-2] for c in SSH]
    cmds = [c["args"][-1] for c in SSH]
    assert hosts[0] == f"kaliuser@{KALI_IP}" and cmds[0].startswith("scp ")
    assert f"siemuser@{SIEM_IP}:" in cmds[0] and f"{sha}.zip" in cmds[0]
    assert hosts[1] == f"siemuser@{SIEM_IP}" and "/var/yara-test/s.bin" in cmds[1]
    assert "infected" not in cmds[1] and SSH[1]["stdin"].startswith(b"infected")
    assert cmds[-1].startswith("rm -f ") and cmds[-1].endswith(".zip")     # zip deleted
    try:
        us.kali_placer(cfg, kcfg, "../../etc/passwd")
        assert False
    except ValueError:
        pass

def test_same_family_matching():
    assert us.same_family("LockBit 2.0", "LockBit") and us.same_family("RemcosRAT", "Remcos")
    assert not us.same_family("AsyncRAT", "AgentTesla") and not us.same_family("", "X")

# ── unreachable: friendly error, no host for non-admins ─────────────────────
def test_unreachable_gives_a_friendly_error():
    setup(answer=TIMEOUT)
    rid = new_rule()
    r = deploy(rid)
    assert r.status_code == 503 and r.json()["detail"] == lab.MSG_UNREACHABLE
    assert SIEM_IP not in r.text and KALI_IP not in r.text
    assert audits("rule_deploy_failed")[-1]["environment"] == "ubuntu-siem"
    assert lab.known_unavailable("ubuntu-siem") and not lab.known_unavailable("kali-lab")
    setup(answer=TIMEOUT)
    r = deploy(new_rule(ADMIN), ADMIN)
    assert r.status_code == 503 and "(admin:" in r.json()["detail"]
    assert SIEM_IP not in r.text

def test_lab_status_has_environment_2_without_the_host():
    setup()
    r = client.get("/lab/status", headers=A)
    assert r.status_code == 200 and set(r.json()["ubuntu_siem"]) == {
        "enabled", "available", "can_use", "reason"}
    assert SIEM_IP not in r.text and KALI_IP not in r.text
    setup("false")
    assert client.get("/lab/status", headers=A).json()["ubuntu_siem"]["can_use"] is False
    assert SSH == []

def test_validate_endpoint_points_to_deploy():
    setup()
    r = client.post(f"/rules/{new_rule()}/validate?environment=ubuntu-siem", headers=A)
    assert r.status_code == 400 and "/deploy" in r.json()["detail"]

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
