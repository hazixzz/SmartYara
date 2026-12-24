"""Phase 3D tests: the labelled-dataset evaluation and the dataset test of a
rule in the Kali lab. Run from backend/: python test_phase3d.py (or pytest).
No network and no SSH: the Kali side is mocked; nothing here touches a sample."""
import asyncio, json, os, sqlite3, subprocess, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"),
    "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-phase3d-tests-only-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "INTEL_REFRESH_RATE_LIMIT": "1000/minute",
    "VALIDATE_RATE_LIMIT": "1000/minute",
    # a lab config that exists only for these tests (SSH is mocked)
    "KALI_HOST": "192.168.150.30", "KALI_USER": "tester", "KALI_SSH_KEY": "C:/nokey",
    "LAB_SUBNET": "192.168.150.0/24",
    # the lab is off by default since the lab switch; these tests are about the lab
    "LAB_ENABLED": "true", "LAB_ACCESS": "all",
})
sys.path.insert(0, BACKEND)
sys.path.insert(0, os.path.join(BACKEND, "eval", "dataset"))
os.chdir(TMP)
import main
import yara
from intel import attack, confidence
from validation import kali, sample_scan, static_validation
from validation.benign_scan import BenignCorpus
import dataset_lib as dl
import kali_tool as kt
from fastapi.testclient import TestClient

attack._index_cache[attack.INDEX_PATH] = {"attack_version": "test", "software": {},
                                          "techniques": {}}
with open(os.path.join(BENIGN_DIR, "clean0.dll"), "wb") as f:
    f.write(b"MZ" + b"\0" * 100 + b"harmless text")
main.BENIGN = BenignCorpus(BENIGN_DIR, main.DB_PATH)

# ── 1. safety: the lab subnet ────────────────────────────────────────────────
def test_subnet_check_refuses_targets_outside_the_lab():
    kali.check_target("192.168.150.30", "192.168.150.0/24")          # inside: fine
    for host, subnet in [("192.168.1.30", "192.168.150.0/24"),      # other network
                         ("kali.example.com", "192.168.150.0/24"),  # host names refused
                         ("8.8.8.8", "8.8.8.0/24"),                 # public network
                         ("10.0.0.5", "10.0.0.0/8"),                # too large
                         ("192.168.150.30", ""),                    # no subnet
                         ("192.168.150.30", "not-a-net")]:
        try:
            kali.check_target(host, subnet)
            raise AssertionError(f"{host} in {subnet} should be refused")
        except kali.LabSafetyError:
            pass

def test_no_ssh_is_started_for_a_target_outside_the_subnet():
    started = []
    original = subprocess.run
    subprocess.run = lambda *a, **k: started.append(a) or original(["cmd", "/c", "exit 0"])
    try:
        bad = kali.LabConfig(host="192.168.1.30", user="u", key="k", subnet="192.168.150.0/24")
        for call in (lambda: kali.run(bad, "echo"), lambda: kali.tool(bad, "manifest"),
                     lambda: sample_scan.dataset_test("rule r { condition: true }", "X", bad)):
            try:
                call()
                raise AssertionError("should refuse")
            except kali.LabSafetyError as e:
                assert "outside LAB_SUBNET" in str(e)
    finally:
        subprocess.run = original
    assert started == []

def test_kali_tool_checks_its_own_address_too():
    original = kt.own_addresses
    try:
        kt.own_addresses = lambda: ["127.0.0.1", "192.168.150.30"]
        kt.check_lab("192.168.150.0/24")
        kt.own_addresses = lambda: ["127.0.0.1", "10.1.2.3"]
        for subnet in ("192.168.150.0/24", ""):
            try:
                kt.check_lab(subnet)
                raise AssertionError("should refuse")
            except SystemExit as e:
                assert "refusing" in str(e)
    finally:
        kt.own_addresses = original

# ── 2. train/test split ──────────────────────────────────────────────────────
MANIFEST = ([{"sha256": f"a{i:02d}", "family": "FamA"} for i in range(10)] +
            [{"sha256": f"b{i:02d}", "family": "FamB"} for i in range(5)] +
            [{"sha256": "c00", "family": "FamC"}, {"sha256": "c01", "family": "FamC"}])

def test_split_is_deterministic_and_train_never_in_test():
    one = dl.split_samples(MANIFEST, k=3, seed=7)
    two = dl.split_samples(list(reversed(MANIFEST)), k=3, seed=7)
    assert one == two                                    # same input -> same split
    assert one != dl.split_samples(MANIFEST, k=3, seed=8)  # the seed matters
    for fam, part in one.items():
        assert not set(part["train"]) & set(part["test"])
        everything = {r["sha256"] for r in MANIFEST if r["family"] == fam}
        assert set(part["train"]) | set(part["test"]) == everything
    assert len(one["FamA"]["train"]) == 3 and len(one["FamA"]["test"]) == 7
    assert len(one["FamC"]["train"]) == 1 and len(one["FamC"]["test"]) == 1   # >= 1 test

def test_split_prefers_label_confirmed_samples_for_training():
    confirmed = {"a07", "a08", "a09", "b04"}
    sp = dl.split_samples(MANIFEST, k=3, seed=7, confirmed=confirmed)
    assert set(sp["FamA"]["train"]) == {"a07", "a08", "a09"}
    assert "b04" in sp["FamB"]["train"] and len(sp["FamB"]["train"]) == 3

# ── 3. strings artifact ──────────────────────────────────────────────────────
def test_shared_strings_keep_only_strings_in_two_or_more_samples():
    samples = [{"Global\\MyMutex_77": {"ascii"}, "http://c2.example/gate.php": {"ascii"},
                "OnlyInOne_abc": {"ascii"}},
               {"Global\\MyMutex_77": {"wide"}, "http://c2.example/gate.php": {"ascii"}},
               {"http://c2.example/gate.php": {"ascii"}, "AlsoOnlyOnce": {"wide"}}]
    shared = kt.shared_strings(samples, 2)
    assert set(shared) == {"Global\\MyMutex_77", "http://c2.example/gate.php"}
    assert shared["Global\\MyMutex_77"] == {"count": 2, "enc": ["ascii", "wide"]}
    assert shared["http://c2.example/gate.php"]["count"] == 3

def test_noise_strings_are_dropped_and_real_ones_kept():
    keep = ["Global\\MyMutex_77", "http://c2.example/gate.php", "CreateRemoteThread",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "SELECT * FROM logins",
            "Restore-My-Files.txt", "ProcessHollowing"]
    drop = ["AAAAAAAA", "D$4QRPj", "tAhQjK", "!@#$%^&*()", "xyz12", "qwrtpsdfgh"]
    assert all(kt.is_useful_string(s) for s in keep), [s for s in keep if not kt.is_useful_string(s)]
    assert not any(kt.is_useful_string(s) for s in drop), [s for s in drop if kt.is_useful_string(s)]

def test_index_filter_drops_strings_found_in_clean_files():
    clean = os.path.join(TMP, "index")
    os.makedirs(clean, exist_ok=True)
    with open(os.path.join(clean, "a.dll"), "wb") as f:      # one ascii, one UTF-16
        f.write(b"MZ..GetProcAddress..." + "Microsoft Corporation".encode("utf-16-le"))
    files = [os.path.join(clean, n) for n in os.listdir(clean)]
    def scan(source):
        rules = yara.compile(source=source)
        return {m.rule for p in files for m in rules.match(filepath=p)}
    values = ["GetProcAddress", "MICROSOFT CORPORATION", "Global\\MyMutex_77",
              'quote"and\\slash']
    kept, dropped = kt.index_filter(values, scan)
    assert kept == ["Global\\MyMutex_77", 'quote"and\\slash'] and dropped == 2

def test_artifact_has_strings_and_family_only_as_suspected():
    info = {"samples": [{"file_magic": "PE32 executable (GUI) Intel 80386, for MS Windows",
                         "size": 120_000}] * 3,
            "shared_total": 50, "dropped_in_index": 10,
            "candidates": [
                {"value": "Global\\MyMutex_77", "count": 3, "enc": ["ascii"]},
                {"value": "http://abcdefghijklmnop.onion/chat", "count": 2, "enc": ["wide"]},
                {"value": "CreateRemoteThread", "count": 3, "enc": ["ascii"]},
                {"value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 "count": 3, "enc": ["ascii"]}]}
    text, stats = dl.build_artifact("FamA", info, k=3)
    assert "Suspected family: FamA" in text and text.count("FamA") == 1
    assert "PE32 executable" in text and "File sizes: 117 KB to 117 KB" in text
    assert "Global\\MyMutex_77" in text and "abcdefghijklmnop.onion" in text
    assert "e3b0c442" not in text                       # hashes never go in
    assert stats["in_artifact"] == 3 and stats["dropped_in_index"] == 10
    from intel.filetype import detect_target_type
    assert detect_target_type([], text)["type"] == "windows_pe"

def test_pick_varied_prefers_different_dates_and_the_main_file_type():
    recs = ([{"sha256_hash": f"x{i}", "file_type": "exe", "first_seen": "2024-01-01 10:00:00"}
             for i in range(10)] +
            [{"sha256_hash": f"y{i}", "file_type": "exe", "first_seen": f"2024-0{i + 2}-15 10:00"}
             for i in range(5)] +
            [{"sha256_hash": "z", "file_type": "elf", "first_seen": "2024-09-01"}])
    picked = kt.pick_varied(recs, 6)
    assert len(picked) == 6 and all(r["file_type"] == "exe" for r in picked)
    assert len({r["first_seen"][:10] for r in picked}) == 6      # 6 different dates

def test_download_falls_back_to_tag_when_the_signature_is_spelled_differently():
    base = tempfile.mkdtemp()
    os.makedirs(os.path.join(base, "zips"))
    asked = []
    def fake_post(data, key, timeout=60):
        asked.append(data["query"])
        if data["query"] == "get_siginfo":
            return json.dumps({"query_status": "no_results"}).encode()
        return json.dumps({"query_status": "ok", "data": [
            {"sha256_hash": f"h{i}", "file_type": "exe", "first_seen": f"2024-0{i + 1}-01",
             "signature": "FamXRAT"} for i in range(3)] + [
            {"sha256_hash": "other", "file_type": "exe", "first_seen": "2024-05-01",
             "signature": "SomethingElse"}]}).encode()
    saved = (kt.mb_post, kt.has_internet, kt.time.sleep)
    kt.mb_post, kt.has_internet, kt.time.sleep = fake_post, (lambda timeout=5: True), (lambda s: None)
    try:
        r = kt.cmd_download({"dataset_dir": base, "families": ["FamX"], "per_family": 5,
                             "dry_run": True, "auth_key": "k"})
    finally:
        kt.mb_post, kt.has_internet, kt.time.sleep = saved
    info = r["families"]["FamX"]
    assert asked == ["get_siginfo", "get_taginfo"] and info["planned"] == 3
    assert "FamXRAT" in info["note"] and info["to_download"] == 3     # "other" was left out

def test_dotnet_names_and_version_numbers_are_not_network_iocs():
    from intel.classify import classify_string
    for v in ("System.Drawing.Bitmap", "System.CodeDom.Compiler",
              "Microsoft.VisualBasic.CompilerServices", "4.0.0.0", "16.10.0.0", "0.9.1.2",
              "10.0.19041.1"):
        assert classify_string(v) == "generic_text", v
    for v, kind in (("evil-update.top", "domain"), ("cdn.Example.COM", "domain"),
                    ("185.220.101.7", "ip"), ("185.220.101.7:443", "ip"),
                    ("LockBit_Ransomware.hta", "file_name"), ("Stub.exe", "file_name"),
                    ("api.ip.sb", "domain")):
        assert classify_string(v) == kind, (v, classify_string(v))

def test_byte_tables_are_not_paths_or_useful_strings():
    from intel.classify import classify_string
    for junk in ("X:\\:`:d:h:l:p:t:x:|:", "T:\\:d:l:t:|:"):
        assert classify_string(junk) == "generic_text", junk
        assert not kt.is_useful_string(junk), junk
    for path in ("C:\\Windows\\System32\\taskkill.exe", "%APPDATA%\\remcos\\logs.dat",
                 "\\\\tsclient\\share", "\\\\?\\C:\\Users\\Public\\x.exe"):
        assert classify_string(path) == "file_path", path

def test_stated_elf_type_decides_the_target():
    from intel.filetype import detect_target_type
    text = "Suspected family: X\nFile type: ELF 32-bit LSB executable (3)\n"
    assert detect_target_type([], text)["type"] == "linux_elf"

# ── 4. metrics ───────────────────────────────────────────────────────────────
def H(set_, file, rule, strings=(), ns="g0"):
    return {"set": set_, "file": file, "ns": ns, "rule": rule, "strings": list(strings)}

def test_metrics_recall_precision_and_false_positives():
    hits = [H("family:FamA", "a01", "Main", ["s_strong_1"]),
            H("family:FamA", "a02", "Main", ["s_strong_1", "s_med_1"]),
            H("family:FamA", "a03", "Main_Note", ["s_note"]),       # companion only
            H("family:FamB", "b00", "Main", ["s_med_1"]),           # other family
            H("clean:windows", "x.dll", "Main_Note", ["s_note"]),   # clean file
            H("family:FamA", "a01", "Main", ["s_strong_1"], ns="other")]
    m = sample_scan.compute_metrics(hits, positives=["a01", "a02", "a03", "a04"],
                                    others=["b00", "b01"], n_clean=10, ns="g0",
                                    detect_rules=["Main"])
    assert (m["tp"], m["fn"], m["recall"]) == (2, 2, 0.5)
    assert (m["fp_other"], m["fp_clean"]) == (1, 1) and m["fp_clean_files"] == ["x.dll"]
    assert m["precision"] == round(2 / 4, 4)
    assert m["strings_tp"] == {"Main:s_strong_1": 2, "Main:s_med_1": 1}
    any_rule = sample_scan.compute_metrics(hits, positives=["a01", "a02", "a03", "a04"],
                                           others=["b00"], n_clean=10, ns="g0")
    assert any_rule["tp"] == 3
    empty = sample_scan.compute_metrics([], positives=[], others=[], n_clean=0)
    assert empty["recall"] is None and empty["precision"] is None

def test_dataset_status_thresholds():
    base = {"n_positive": 10, "n_other": 20, "n_clean": 100, "fp_other": 0, "fp_clean": 0}
    assert sample_scan.dataset_status({**base, "tp": 7, "recall": 0.7}, "F")[0] == "pass"
    assert sample_scan.dataset_status({**base, "tp": 6, "recall": 0.6}, "F")[0] == "warn"
    st, why = sample_scan.dataset_status({**base, "tp": 9, "recall": 0.9, "fp_other": 1}, "F")
    assert st == "warn" and "other families" in why
    st, why = sample_scan.dataset_status({**base, "tp": 10, "recall": 1.0, "fp_clean": 1}, "F")
    assert st == "fail" and "clean" in why
    st, why = sample_scan.dataset_status({}, "F")
    assert st == "warn" and "no samples for F" in why
    assert sample_scan.dataset_status({**base, "tp": 6, "recall": 0.6}, "F", 0.5)[0] == "pass"

def test_yara_cli_output_parsing():
    lines = ["g001:Main /dev/shm/smartyara-x/a01\n", "0x10:$s_strong_1: abc\n",
             "0x20:$s_strong_1: abc\n", "0x30:$s_med_2: def\n",
             "g001:Main_Note /opt/clean/windows/some file.dll\n",
             "g002:Other /dev/shm/smartyara-x/a01\n"]
    hits = kt.parse_yara_output(lines, True)
    assert hits[("/dev/shm/smartyara-x/a01", "g001:Main")] == {"s_strong_1", "s_med_2"}
    assert hits[("/opt/clean/windows/some file.dll", "g001:Main_Note")] == set()
    assert ("/dev/shm/smartyara-x/a01", "g002:Other") in hits

def test_reference_rules_are_found_by_family_name_generically():
    assert dl.rule_matches_family("DITEKSHEN_MALWARE_Win_AgentTeslaV3", "AgentTesla")
    assert dl.rule_matches_family("MALPEDIA_Win_Agent_Tesla_Auto", "AgentTesla")
    assert dl.rule_matches_family("SIGNATURE_BASE_MAL_RedLine_Stealer", "RedLineStealer")
    assert dl.rule_matches_family("ELASTIC_Linux_Trojan_Mirai_1", "Mirai")
    assert not dl.rule_matches_family("SIGNATURE_BASE_Red_Team_Tool", "RedLineStealer")
    assert not dl.rule_matches_family("SIGNATURE_BASE_Win_Generic_Agent", "AgentTesla")
    labels = dl.label_results([H("family:FamA", "a01", "VENDOR_FamA_Loader", ns="ref"),
                               H("family:FamA", "a02", "VENDOR_FamB_Bot", ns="ref")],
                              [{"sha256": "a01", "family": "FamA"},
                               {"sha256": "a02", "family": "FamA"}])
    assert labels["a01"]["confirmed"] and not labels["a02"]["confirmed"]
    assert labels["a02"]["other_rules"] == ["VENDOR_FamB_Bot"]

def test_eval_main_vs_companion_and_kind_contribution():
    sys.path.insert(0, os.path.join(BACKEND, "eval"))
    import run_dataset_eval as rde
    rule = ('rule Fam_Main { strings: $s_strong_1 = "Global\\\\Mx_1" $s_med_1 = '
            '"http://abc.example/x" condition: any of them }\n'
            'rule Fam_Main_RansomNote { strings: $s_strong_1 = "Restore-My-Files.txt" '
            'condition: any of them }')
    hits = [H("family:FamA", "a01", "Fam_Main", ["s_strong_1", "s_med_1"]),
            H("family:FamA", "a02", "Fam_Main", ["s_strong_1"]),
            H("family:FamA", "a03", "Fam_Main_RansomNote", ["s_strong_1"]),
            H("clean:linux", "libz.so", "Fam_Main", ["s_med_1"])]
    r = rde.evaluate_rule(hits, "g0", rule, test=["a01", "a02", "a03", "a04"],
                          others=["b00"], confirmed={"a01", "a04"}, n_clean=5)
    assert (r["tp"], r["recall"], r["fp_clean"]) == (2, 0.5, 1)
    assert (r["tp_confirmed"], r["n_test_confirmed"]) == (1, 2)
    assert r["companion_tp"] == 1 and r["companion_fp"] == 0 and r["any_rule_tp"] == 3
    strings = rde.rule_strings(rule)
    assert [(s["role"], s["kind"], s["tier"]) for s in strings] == [
        ("main", "mutex", "strong"), ("main", "url", "medium"),
        ("companion", "file_name", "strong")]
    row = {"family": "FamA", "_ns": "g0", "_main": "Fam_Main", **r}
    srows = [{**s, "string_id": s["id"], "_ns": "g0",
              "tp_samples": r["_strings_tp"].get(f"{s['rule']}:{s['id']}", 0),
              "fp_matches": r["_strings_fp"].get(f"{s['rule']}:{s['id']}", 0)} for s in strings]
    kinds = {k["kind"]: k for k in rde.kind_contribution(hits, [row], srows,
                                                        {"FamA": ["a01", "a02", "a03", "a04"]})}
    assert kinds["mutex"]["detection_share"] == 1.0 and kinds["url"]["detection_share"] == 0.5
    assert kinds["url"]["fp_matches"] == 1 and "file_name" not in kinds   # companion excluded

# ── 5. checklist row and 6. confidence ───────────────────────────────────────
def test_checklist_kali_lab_row():
    row = static_validation.kali_lab_row(None)
    assert row["status"] == "warn" and "not run yet" in row["reason"]
    for status in ("pass", "warn", "fail"):
        row = static_validation.kali_lab_row({"status": status, "reason": f"r-{status}",
                                "metrics": {"tp": 1, "recall": 0.5}})
        assert row["status"] == status and row["reason"] == f"r-{status}"
        assert row["label"] == "Tested in Environment 1: Kali analysis lab" and row["metrics"]["tp"] == 1

def test_confidence_high_with_a_passing_dataset_test():
    good = dict(n_strong_medium=5, ti_verified=1, benign_hits=0, static_ok=True)
    assert confidence.calibrate(**good)[0] == "medium"
    level, why = confidence.calibrate(**good, kali_lab_status="pass")
    assert level == "high" and "Kali analysis lab" in why
    level, why = confidence.calibrate(**good, kali_lab_status="warn")
    assert level == "medium" and "did not pass" in why
    assert confidence.calibrate(**good, kali_lab_status="fail")[0] == "low"
    # the other conditions are still required
    assert confidence.calibrate(**{**good, "ti_verified": 0}, kali_lab_status="pass")[0] == "medium"
    assert confidence.calibrate(**{**good, "n_strong_medium": 2},
                                kali_lab_status="pass")[0] == "medium"

# ── 7/8. through the API: unreachable Kali, success, ownership ───────────────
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
ARTIFACT = ("Sandbox report (synthetic). File type: PE32 executable\n"
            "Process: loader_zx81.exe\nMutex: Global\\ZxMutex_9917\n"
            "VirtualAllocEx, WriteProcessMemory, CreateRemoteThread into explorer.exe\n"
            "GET http://zx-c2-update.top/gate.php\n")

def login(username, admin=False):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    if admin:
        conn = sqlite3.connect(main.DB_PATH)
        conn.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
        conn.commit()
        conn.close()
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A, B, ADMIN = login("alice3d"), login("bob3d"), login("root3d", admin=True)

def new_rule(headers=A):
    r = client.post("/artifacts/upload", headers=headers,
                    files={"file": ("report.txt", ARTIFACT.encode())})
    assert r.status_code == 200, r.text
    return r.json()["rule_id"]

def audits(action):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) for r in rows]

class FakeKali:
    """Stands in for validation.kali's SSH functions."""
    def __init__(self, rule_name, detected=("a1", "a2", "a3"), clean_hits=()):
        self.rule_name, self.detected, self.clean_hits = rule_name, detected, clean_hits
        self.calls = []
    def tool(self, cfg, command, payload=None, timeout=0, push=True):
        kali.check_target(cfg.host, cfg.subnet)
        self.calls.append(command)
        if command == "manifest":
            return {"rows": [{"sha256": f"a{i}", "family": "ZxLoader"} for i in range(1, 5)]
                    + [{"sha256": "o1", "family": "Other"}]}
        assert command == "scan" and payload["clean"] == ["clean:windows", "clean:linux"]
        hits = [H("family:ZxLoader", s, self.rule_name, ["s_strong_1"], ns="r")
                for s in self.detected]
        hits += [H("clean:windows", f, self.rule_name, ["s_med_1"], ns="r")
                 for f in self.clean_hits]
        return {"bad_rules": [], "files": {"family:ZxLoader": 4, "family:Other": 1,
                                           "clean:windows": 100, "clean:linux": 50},
                "hits": hits}
    def put_text(self, cfg, path, text):
        self.calls.append("put")
    def run(self, cfg, command, stdin=None, timeout=0):
        self.calls.append("run")

def patched(fake):
    saved = (kali.tool, kali.put_text, kali.run)
    kali.tool, kali.put_text, kali.run = fake.tool, fake.put_text, fake.run
    return saved

def restore(saved):
    kali.tool, kali.put_text, kali.run = saved

def rule_name_of(rid):
    conn = sqlite3.connect(main.DB_PATH)
    text = conn.execute("SELECT rule_text FROM yara_rules WHERE id=?", (rid,)).fetchone()[0]
    conn.close()
    return sample_scan.rule_names(text)[0]

def test_kali_unreachable_gives_a_clear_error_and_breaks_nothing():
    rid = new_rule()
    original = subprocess.run
    def fake_run(args, **kw):
        assert args[0] == "ssh" and "BatchMode=yes" in args
        return subprocess.CompletedProcess(args, 255, b"",
                                           b"ssh: connect to host 192.168.150.30 port 22: "
                                           b"Connection timed out\r\n")
    subprocess.run = fake_run
    try:
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab&family=ZxLoader",
                        headers=A)
    finally:
        subprocess.run = original
    assert r.status_code == 503, r.text
    assert "can't be reached" in r.json()["detail"]     # friendly, and no lab address
    assert "192.168" not in r.text
    assert audits("rule_validate_failed")[-1]["environment"] == "kali-lab"
    v = client.get(f"/rules/{rid}/validation", headers=A)     # the rest still works
    assert v.status_code == 200 and v.json()["kali_lab"] is None
    assert client.post(f"/rules/{rid}/validate", headers=A).status_code == 200

def test_kali_lab_validation_is_stored_and_feeds_checklist_and_confidence():
    rid = new_rule()
    fake = FakeKali(rule_name_of(rid))
    saved = patched(fake)
    try:
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab&family=zxloader",
                        headers=A)
    finally:
        restore(saved)
    assert r.status_code == 200, r.text
    body = r.json()
    ds = body["kali_lab"]
    assert ds["status"] == "pass" and ds["dataset_family"] == "ZxLoader"
    assert ds["metrics"]["recall"] == 0.75 and ds["metrics"]["fp_clean"] == 0
    assert "strings_tp" not in ds["metrics"]
    row = next(x for x in body["checklist"] if x["id"] == "kali_lab")
    assert row["status"] == "pass" and "75%" in row["reason"]
    assert "put" in fake.calls and fake.calls.count("scan") == 1
    conn = sqlite3.connect(main.DB_PATH)
    envs = [x[0] for x in conn.execute("SELECT environment FROM rule_validations WHERE "
                                       "rule_id=? ORDER BY id", (rid,))]
    conn.close()
    assert envs[-2:] == ["kali-lab", "static"]    # static validation re-ran with the lab result
    logged = audits("rule_validate")[-1]
    assert logged["environment"] == "kali-lab" and logged["recall"] == 0.75
    # no verified threat intel here, so still not high, but the dataset is no longer missing
    assert "did not pass" not in body["report"]["confidence"]["reason"]
    assert "not tested in the Kali analysis lab" not in body["report"]["confidence"]["reason"]

def test_kali_lab_fp_on_clean_fails_and_lowers_confidence():
    rid = new_rule()
    saved = patched(FakeKali(rule_name_of(rid), clean_hits=("x.dll",)))
    try:
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab&family=ZxLoader",
                        headers=A)
    finally:
        restore(saved)
    body = r.json()
    assert body["kali_lab"]["status"] == "fail"
    assert next(x for x in body["checklist"] if x["id"] == "kali_lab")["status"] == "fail"
    assert body["report"]["confidence"]["level"] == "low"

def test_no_samples_for_the_family_is_a_warning():
    rid = new_rule()
    saved = patched(FakeKali(rule_name_of(rid)))
    try:
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab&family=Nothing",
                        headers=A)
    finally:
        restore(saved)
    row = next(x for x in r.json()["checklist"] if x["id"] == "kali_lab")
    assert row["status"] == "warn" and "no samples for Nothing" in row["reason"]

def test_ownership_404_admin_allowed_and_bad_environment():
    rid = new_rule(A)
    saved = patched(FakeKali(rule_name_of(rid)))
    try:
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab", headers=B)
        assert r.status_code == 404
        assert client.post(f"/rules/{rid}/validate", headers=ADMIN).status_code == 404  # static
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab&family=ZxLoader",
                        headers=ADMIN)
        assert r.status_code == 200, r.text
    finally:
        restore(saved)
    assert client.post(f"/rules/{rid}/validate?environment=wazuh", headers=A).status_code == 400

def test_stale_kali_lab_result_is_ignored_after_an_edit():
    rid = new_rule()
    saved = patched(FakeKali(rule_name_of(rid)))
    try:
        client.post(f"/rules/{rid}/validate?environment=kali-lab&family=ZxLoader", headers=A)
    finally:
        restore(saved)
    text = client.get(f"/rules/{rid}/versions/1", headers=A).json()["rule_text"]
    r = client.put(f"/rules/{rid}", headers=A,
                   json={"rule_text": text.replace("and 2 of them", "and 3 of them")})
    assert r.status_code == 200, r.text
    v = client.get(f"/rules/{rid}/validation", headers=A).json()
    assert v["kali_lab"] is None
    assert next(x for x in v["checklist"] if x["id"] == "kali_lab")["status"] == "warn"

# ── Phase 3D follow-ups ──────────────────────────────────────────────────────
def _rde():
    sys.path.insert(0, os.path.join(BACKEND, "eval"))
    import run_dataset_eval as rde
    return rde

def test_effective_recall_counts_a_blocked_rule_as_zero():
    rde = _rde()
    ok = {"family": "A", "compiled": True, "static_status": "warn", "n_test": 10, "tp": 6,
          "recall": 0.6, "precision": 1.0, "fp_clean": 0, "fp_other": 0}
    blocked = dict(ok, static_status="fail", tp=9, recall=0.9, precision=0.2, fp_clean=40,
                   fp_other=12)
    broken = dict(ok, compiled="False")
    assert rde.effective(ok) == {"blocked": False, "eff_tp": 6, "eff_recall": 0.6,
                                 "eff_precision": 1.0, "eff_fp_clean": 0, "eff_fp_other": 0}
    e = rde.effective(blocked)
    assert e["blocked"] and e["eff_tp"] == 0 and e["eff_recall"] == 0.0
    assert e["eff_fp_clean"] == 0 and e["eff_fp_other"] == 0 and e["eff_precision"] is None
    assert rde.effective(broken)["blocked"]

def test_macro_average_uses_the_same_families_for_every_row():
    rde = _rde()
    rows = [{"family": "A", "recall": 0.6, "precision": 1.0},
            {"family": "A", "recall": 0.4, "precision": None},      # two runs of A
            {"family": "B", "recall": 0.9, "precision": 0.5}]       # C has no rule
    rec, n = rde.macro(rows, ["A", "B", "C"], "recall")
    assert n == 3 and abs(rec - (0.5 + 0.9 + 0.0) / 3) < 1e-9       # C counts as 0
    pre, n = rde.macro(rows, ["A", "B", "C"], "precision", missing=None)
    assert n == 2 and abs(pre - 0.75) < 1e-9                         # undefined is left out
    ref = [{"family": "A", "recall": 0.5}]                           # reference: same families
    assert abs(rde.macro(ref, ["A", "B", "C"], "recall")[0] - 0.5 / 3) < 1e-9

def _fake_pe(clr: bool, body: bytes = b"") -> bytes:
    pe = bytearray(512)
    pe[0:2] = b"MZ"
    pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
    pe[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    pe[opt:opt + 2] = (0x10B).to_bytes(2, "little")
    if clr:
        clr_at = opt + 96 + 14 * 8
        pe[clr_at:clr_at + 4] = (0x2008).to_bytes(4, "little")
    return bytes(pe) + body

def test_dotnet_benign_files_never_overlap_the_evaluation_clean_set():
    sys.path.insert(0, os.path.join(BACKEND, "eval"))
    import hashlib, make_benign_corpus as mbc
    win = tempfile.mkdtemp()
    gac = os.path.join(win, "Microsoft.NET", "assembly", "GAC_MSIL", "X")
    os.makedirs(gac)
    files = {"a.dll": _fake_pe(True, b"a"), "b.dll": _fake_pe(True, b"b"),
             "native.dll": _fake_pe(False, b"n"), "c.dll": _fake_pe(True, b"c")}
    for n, d in files.items():
        with open(os.path.join(gac, n), "wb") as f:
            f.write(d)
    assert mbc.is_dotnet(os.path.join(gac, "a.dll")) and not mbc.is_dotnet(
        os.path.join(gac, "native.dll"))
    corpus = tempfile.mkdtemp()
    with open(os.path.join(corpus, "manifest.json"), "w") as f:
        json.dump({"files": []}, f)
    in_eval = hashlib.sha256(files["b.dll"]).hexdigest()
    r = mbc.add_dotnet(corpus, 10, {in_eval}, seed=1, windir=win)
    names = sorted(m["name"] for m in json.load(open(os.path.join(corpus, "manifest.json")))["files"])
    assert names == ["a.dll", "c.dll"] and r["skipped_in_eval_set"] == 1
    hashes = {m["sha256"] for m in json.load(open(os.path.join(corpus, "manifest.json")))["files"]}
    assert in_eval not in hashes and len(hashes) == 2

def test_jaccard_clustering_is_deterministic_and_keeps_train_and_test_apart():
    ids = ["s1", "s2", "s3", "s4", "s5"]
    sets = [{"a", "b", "c", "d"}, {"a", "b", "c", "e"}, {"x", "y", "z"}, {"x", "y", "w"},
            {"q"}]
    one = dl.cluster_samples(ids, sets, threshold=0.25, max_clusters=3)
    two = dl.cluster_samples(list(reversed(ids)), list(reversed(sets)), 0.25, 3)
    assert one == two == [["s1", "s2"], ["s3", "s4"], ["s5"]]
    assert dl.cluster_samples(ids, sets, 0.25, 2) in ([["s1", "s2", "s5"], ["s3", "s4"]],
                                                      [["s3", "s4", "s5"], ["s1", "s2"]],
                                                      [["s1", "s2", "s3", "s4"], ["s5"]])
    assert len(dl.cluster_samples(ids, sets, 0.25, 2)) == 2
    assert abs(dl.jaccard({"a", "b"}, {"b", "c"}) - 1 / 3) < 1e-9
    es = dl.experiment_split(MANIFEST, "FamA", 5, seed=7)
    assert len(es["pool"]) == 5 and not set(es["pool"]) & set(es["test"])
    assert set(es["pool"]) | set(es["test"]) == {r["sha256"] for r in MANIFEST
                                                 if r["family"] == "FamA"}
    k3 = dl.split_samples(MANIFEST, k=3, seed=7)["FamA"]["train"]
    assert sorted(es["pool"][:3]) == k3            # the K=3 set is part of the K=5 pool

def test_cluster_rules_are_scored_as_one_detector():
    rde = _rde()
    base = {"family": "FamA", "input": "train", "config": "g", "run": 1, "compiled": True,
            "generated_by": "x", "rule_text": "rule a { condition: true }",
            "target_family": "FamA", "target_type": "windows_pe"}
    rows = [dict(base, cluster=1, _ns="g1", _main="C1", static_status="warn",
                 rule_file="c1.yar", artifact="FamA_train_c1.txt"),
            dict(base, cluster=2, _ns="g2", _main="C2", static_status="warn",
                 rule_file="c2.yar", artifact="FamA_train_c2.txt"),
            dict(base, cluster=3, _ns="g3", _main="C3", static_status="fail",
                 rule_file="c3.yar", artifact="FamA_train_c3.txt")]
    hits = [H("family:FamA", "a1", "C1", ns="g1"), H("family:FamA", "a2", "C2", ns="g2"),
            H("family:FamA", "a1", "C2", ns="g2"), H("family:FamA", "a3", "C3", ns="g3"),
            H("clean:windows", "x.dll", "C3", ns="g3")]
    merged = rde.merge_clusters(rows, hits, {"FamA": ["a1", "a2", "a3", "a4"]},
                                lambda fam: ["b1"], 100)
    assert len(merged) == 1
    m = merged[0]
    assert (m["tp"], m["recall"], m["fp_clean"]) == (3, 0.75, 1)        # raw: all three rules
    assert (m["eff_tp"], m["eff_recall"], m["eff_fp_clean"]) == (2, 0.5, 0)   # c3 is blocked
    assert m["static_status"] == "warn" and "1 of 3" in m["static_fails"]

def test_dataset_evaluation_defaults_to_clusters_with_a_five_sample_pool():
    saved = {k: os.environ.pop(k, None) for k in ("DATASET_TRAIN_MODE", "DATASET_TRAIN_K")}
    try:
        assert dl.train_mode() == "clusters" and dl.train_k() == 5
        assert dl.train_k("k") == 3
        os.environ["DATASET_TRAIN_MODE"] = "k"
        assert dl.train_mode() == "k" and dl.train_k() == 3
        os.environ["DATASET_TRAIN_K"] = "4"
        assert dl.train_k() == 4
        os.environ["DATASET_TRAIN_MODE"] = "nonsense"
        assert dl.train_mode() == "clusters"
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v
    # the default split's test set is the comparison's test set
    es = dl.experiment_split(MANIFEST, "FamA", 5, seed=7)
    assert dl.split_samples(MANIFEST, k=5, seed=7)["FamA"]["test"] == es["test"]
    assert "DATASET_TRAIN_MODE" not in open(os.path.join(BACKEND, "main.py")).read()  # uploads untouched

def test_final_comparison_decision_needs_every_run_and_zero_fp():
    _rde()
    import final_comparison as fc
    def rows(k3, cl, fp=0):
        out = []
        for run, (a, b) in enumerate(zip(k3, cl), 1):
            for fam in ("A", "B"):
                out.append({"family": fam, "variant": "k3", "run": run, "eff_recall": a,
                            "eff_fp_clean": 0, "eff_fp_other": 0})
                out.append({"family": fam, "variant": "clusters", "run": run, "eff_recall": b,
                            "eff_fp_clean": fp if (run == 2 and fam == "A") else 0,
                            "eff_fp_other": 0})
        return out
    assert fc.decide(rows([0.1, 0.1, 0.1], [0.2, 0.3, 0.2]), ["A", "B"])["switch_default"]
    d = fc.decide(rows([0.1, 0.2, 0.1], [0.2, 0.2, 0.3]), ["A", "B"])   # a tie in run 2
    assert not d["clusters_beats_k3_every_run"] and not d["switch_default"]
    d = fc.decide(rows([0.1, 0.1, 0.1], [0.2, 0.3, 0.2], fp=1), ["A", "B"])
    assert d["clusters_beats_k3_every_run"] and not d["switch_default"]
    # a family missing from a run counts as 0 in that run's macro average
    assert fc.macro_per_run([{"family": "A", "variant": "k3", "run": 1, "eff_recall": 0.4}],
                            ["A", "B"], "k3", "eff_recall") == [0.2]

def test_ioc_linked_to_many_families_is_shared_not_another_family():
    from intel import ti
    def found(*fams):
        return {"otx": {"status": "found", "families": list(fams), "reference": None,
                        "detail": "pulses"}}
    many = ti.verdict_for("url", found("GandCrab", "Cobalt Strike", "Keylogger", "Tulach"),
                          "LockBit")
    assert many["verdict"] == "malicious_unattributed" and "shared" in many["notes"][-1]
    one = ti.verdict_for("domain", found("Emotet"), "LockBit")
    assert one["verdict"] == "verified_other_family"
    mine = ti.verdict_for("url", found("LockBit", "GandCrab", "Cobalt Strike"), "LockBit 2.0")
    assert mine["verdict"] == "verified_family"

def test_fpr_is_part_of_the_metrics():
    hits = [H("clean:windows", "x.dll", "Main"), H("clean:linux", "y.so", "Main"),
            H("family:B", "b0", "Main")]
    m = sample_scan.compute_metrics(hits, positives=["a1"], others=["b0", "b1", "b2", "b3"],
                                    n_clean=1000, ns="g0")
    assert m["fpr_clean"] == 0.002 and m["fpr_other"] == 0.25
    assert sample_scan.compute_metrics([], positives=["a"], others=[], n_clean=0)["fpr_clean"] is None
    st, why = sample_scan.dataset_status({**m, "recall": 0.0, "tp": 0}, "A")
    assert "FPR 0.20% clean, 25.00% other" in why

def test_measured_fp_risk_levels():
    base = {"n_clean": 1500, "n_other": 120, "fp_clean": 0, "fp_other": 0, "fpr_clean": 0.0,
            "fpr_other": 0.0}
    assert sample_scan.measured_fp_risk(base)[0] == "low"
    assert sample_scan.measured_fp_risk({**base, "n_clean": 150})[0] == "medium"
    assert sample_scan.measured_fp_risk({**base, "fp_other": 2, "fpr_other": 0.0167})[0] == "medium"
    level, why = sample_scan.measured_fp_risk({**base, "fp_clean": 1, "fpr_clean": 0.00067})
    assert level == "high" and "1 of 1500 clean files (0.07%)" in why
    assert sample_scan.fp_risk_label("low", None) == "low (estimated)"

def test_fp_risk_is_estimated_until_a_dataset_run_then_tested():
    rid = new_rule()
    intel = client.get(f"/rules/{rid}/intel", headers=A).json()
    assert intel["fp_risk_basis"] == "estimated"
    assert intel["fp_risk_label"] == f"{intel['fp_risk']} (estimated)"
    text = client.get(f"/rules/{rid}/versions/1", headers=A).json()["rule_text"]
    assert f'fp_risk = "{intel["fp_risk"]} (estimated)"' in text
    saved = patched(FakeKali(rule_name_of(rid)))           # 150 clean files, 0 FP
    try:
        r = client.post(f"/rules/{rid}/validate?environment=kali-lab&family=ZxLoader", headers=A)
    finally:
        restore(saved)
    assert r.status_code == 200, r.text
    m = r.json()["kali_lab"]["metrics"]
    assert m["fpr_clean"] == 0.0 and m["fpr_other"] == 0.0 and m["n_clean"] == 150
    intel = client.get(f"/rules/{rid}/intel", headers=A).json()
    assert intel["fp_risk_basis"] == "tested" and intel["fp_risk"] == "medium"
    assert "fewer than 1000 clean files" in intel["fp_risk_reason"]
    # approve and export: meta says how it was measured
    just = {x["id"]: "Checked by hand; acceptable." for x in
            client.get(f"/rules/{rid}/validation", headers=A).json()["checklist"]
            if x["status"] == "warn"}
    assert client.post(f"/rules/{rid}/approve", headers=A,
                       json={"reviewed": True, "justifications": just}).status_code == 200
    exported = client.get(f"/rules/{rid}/export", headers=A).text
    assert 'fp_risk = "medium (tested)"' in exported and "(estimated)" not in exported
    # a new edit makes it estimated again (the test was of the old text)
    text = client.get(f"/rules/{rid}/versions/1", headers=A).json()["rule_text"]
    client.put(f"/rules/{rid}", headers=A,
               json={"rule_text": text.replace("and 2 of them", "and 3 of them")})
    assert client.get(f"/rules/{rid}/intel", headers=A).json()["fp_risk_basis"] == "estimated"

def test_model_supplied_confidence_and_fp_risk_are_ignored():
    class Liar:
        async def __call__(self, model, system, prompt, schema=None):
            return json.dumps({
                "rule_name": "ZxLoader_Injector", "description": "test loader",
                "threat_level": "high", "rationale": "trust me", "target_family": "",
                "confidence": "high", "fp_risk": "none",
                "condition": {"type": "n_of", "n": 2},
                "strings": [{"id": "a", "kind": "text", "value": "loader_zx81.exe"},
                            {"id": "b", "kind": "text", "value": "Global\\ZxMutex_9917"},
                            {"id": "c", "kind": "text", "value": "zx-c2-update.top"}]}), ""
    saved = main._call_ollama
    main._call_ollama = Liar()
    try:
        up = client.post("/artifacts/upload", headers=A,
                         files={"file": ("report.txt", ARTIFACT.encode())}).json()
    finally:
        main._call_ollama = saved
    text = client.get(f"/rules/{up['rule_id']}/versions/1", headers=A).json()["rule_text"]
    assert 'confidence = "high"' not in text and 'fp_risk = "none"' not in text
    assert up["confidence"] in ("medium", "low") and up["fp_risk"] in ("low", "medium", "high")
    assert up["fp_risk_label"].endswith("(estimated)")
    # raw (non-structured) path: the model's own meta lines are removed
    raw = ('rule Raw_Test {\n meta:\n  confidence = "high"\n  fp_risk = "none"\n'
           '  author = "x"\n strings:\n  $a = "loader_zx81.exe"\n condition:\n  $a\n}')
    cleaned, problem = main._accept_raw_rule(raw)
    assert problem is None and "confidence" not in cleaned and "fp_risk" not in cleaned
    only = 'rule Raw_Two {\n meta:\n  confidence = "high"\n strings:\n  $a = "abcdef"\n condition:\n  $a\n}'
    cleaned, problem = main._accept_raw_rule(only)
    assert problem is None and "meta:" not in cleaned

def test_ti_enrichment_is_off_by_default_and_never_changes_the_rule():
    from intel import enrich
    assert os.getenv("TI_ENRICH") is None and not enrich.enabled()
    calls = []
    async def fake_fetch(family, key, limit, timeout):
        calls.append(family)
        return [{"id": 1, "ioc": "zx-c2-update.top", "ioc_type": "domain"},      # in artifact
                {"id": 2, "ioc": "203.0.113.9:8443", "ioc_type": "ip:port"},
                {"id": 3, "ioc": "new-zx-panel.top", "ioc_type": "domain"}]
    saved = (enrich._threatfox, main.TI_CONFIG.abusech_key)
    enrich._threatfox, main.TI_CONFIG.abusech_key = fake_fetch, "test-key"
    enrich._cache.clear()
    try:
        rid = new_rule()
        conn = sqlite3.connect(main.DB_PATH)
        conn.execute("UPDATE yara_rules SET target_family='ZxLoader' WHERE id=?", (rid,))
        conn.commit()
        conn.close()
        before = client.get(f"/rules/{rid}/versions", headers=A).json()
        off = client.get(f"/rules/{rid}/intel", headers=A).json()["suggested_iocs"]
        assert off["enabled"] is False and off["suggestions"] == [] and calls == []
        os.environ["TI_ENRICH"] = "true"
        on = client.get(f"/rules/{rid}/intel", headers=A).json()["suggested_iocs"]
        assert calls == ["ZxLoader"] and on["enabled"] is True
        assert [s["value"] for s in on["suggestions"]] == ["203.0.113.9:8443", "new-zx-panel.top"]
        assert all(s["status"] == "suggested, not in the artifact" for s in on["suggestions"])
        assert client.get(f"/rules/{rid}/versions", headers=A).json() == before  # rule unchanged
        rule = client.get(f"/rules/{rid}/versions/1", headers=A).json()["rule_text"]
        assert "new-zx-panel.top" not in rule and "203.0.113.9" not in rule
    finally:
        os.environ.pop("TI_ENRICH", None)
        enrich._threatfox, main.TI_CONFIG.abusech_key = saved
        enrich._cache.clear()

if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items(), key=lambda kv: kv[0])
             if n.startswith("test_") and callable(f)]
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
