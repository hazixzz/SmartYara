"""Tests for the lab switch, the upload content check and log masking.
Run from backend/: python test_lab_switch.py (or pytest). The lab is faked:
subprocess.run is replaced, so nothing here can ever connect to Kali."""
import io, json, logging, os, sqlite3, subprocess, sys, tempfile, zipfile
from contextlib import redirect_stdout
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
HOST, SUBNET = "10.77.66.55", "10.77.66.0/24"
KEY_PATH, LAB_USER = "C:/Users/someone/.ssh/lab_private_key", "labuser77"
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-lab-switch-tests-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "VALIDATE_RATE_LIMIT": "1000/minute",
    "KALI_HOST": HOST, "KALI_USER": LAB_USER, "KALI_SSH_KEY": KEY_PATH, "LAB_SUBNET": SUBNET,
    "LAB_ENABLED": "false", "LAB_ACCESS": "admin",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import log_safety, main
from intel import attack, confidence
from upload_check import REJECT_MESSAGE, detect_binary_type
from validation import kali, lab, sample_scan
from validation.benign_scan import BenignCorpus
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

# ── the fake lab: every attempted SSH command is recorded, none is run ───────
SSH: list = []
OK = (0, b"ok\n", b"")
TIMEOUT = (255, b"", f"ssh: connect to host {HOST} port 22: Connection timed out".encode())
DENIED = (255, b"", f"{LAB_USER}@{HOST}: Permission denied (publickey).".encode())
ANSWER = {"now": OK}

def fake_run(args, **kw):
    SSH.append(args)
    code, out, err = ANSWER["now"]
    return subprocess.CompletedProcess(args, code, out, err)
subprocess.run = fake_run

def setup_lab(enabled, access="admin", answer=OK):
    os.environ["LAB_ENABLED"], os.environ["LAB_ACCESS"] = enabled, access
    ANSWER["now"] = answer
    SSH.clear()
    lab.reset()

def login(username, admin=False):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    if admin:
        conn = sqlite3.connect(main.DB_PATH)
        conn.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
        conn.commit()
        conn.close()
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A, ADMIN = login("alice_lab"), login("root_lab", admin=True)

def upload(name="report.txt", data=REPORT, headers=A):
    return client.post("/artifacts/upload", headers=headers, files={"file": (name, data)})

def new_rule(headers=A):
    r = upload(headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["rule_id"]

def status(headers):
    r = client.get("/lab/status", headers=headers)
    keys = {"enabled", "available", "can_use", "reason"}
    # top level: Environment 1 (Kali analysis lab); "ubuntu_siem": Environment 2
    assert r.status_code == 200 and set(r.json()) == keys | {"ubuntu_siem"}
    assert set(r.json()["ubuntu_siem"]) == keys
    no_lab_details(r.text)
    return {k: v for k, v in r.json().items() if k != "ubuntu_siem"}   # Environment 1

def kali_lab(rid, headers):
    r = client.post(f"/rules/{rid}/validate?environment=kali-lab", headers=headers)
    no_lab_details(r.text)
    return r

def no_lab_details(text):
    for secret in (HOST, "10.77.66", KEY_PATH, "lab_private_key", ".ssh", LAB_USER):
        assert secret not in text, f"{secret} leaked: {text[:300]}"

def audits(action):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) for r in rows]

def kali_lab_row(rid, headers=A):
    v = client.get(f"/rules/{rid}/validation", headers=headers).json()
    return next(r for r in v["checklist"] if r["id"] == "kali_lab")

# ── 1. the switch ────────────────────────────────────────────────────────────
def test_status_needs_a_login():
    assert client.get("/lab/status").status_code == 401

def test_lab_is_off_and_admin_only_by_default():
    saved = {k: os.environ.pop(k) for k in ("LAB_ENABLED", "LAB_ACCESS")}
    try:
        assert not lab.enabled() and lab.access() == "admin"
        for value in ("", "0", "no", "nonsense"):
            os.environ["LAB_ENABLED"] = os.environ["LAB_ACCESS"] = value
            assert not lab.enabled() and lab.access() == "admin"
    finally:
        os.environ.update(saved)

def test_status_disabled():
    setup_lab("false", "all")
    for who in (A, ADMIN):
        assert status(who) == {"enabled": False, "available": False, "can_use": False,
                               "reason": "Lab testing is not enabled on this server"}
    assert SSH == []

def test_status_admin_only():
    setup_lab("true", "admin")
    s = status(A)
    assert s["enabled"] and not s["available"] and not s["can_use"]
    assert "administrators" in s["reason"] and SSH == []       # no check for this user
    assert status(ADMIN) == {"enabled": True, "available": True, "can_use": True,
                             "reason": None}
    assert len(SSH) == 1

def test_status_for_all_and_the_check_is_cached():
    setup_lab("true", "all")
    assert status(A)["can_use"] and status(ADMIN)["can_use"] and status(A)["can_use"]
    assert len(SSH) == 1                                       # one check for all three
    lab._last["at"] -= lab.CACHE_SECONDS + 1
    status(A)
    assert len(SSH) == 2

def test_status_unreachable_and_auth_failed_show_only_a_generic_reason():
    for answer, why in ((TIMEOUT, "unreachable"), (DENIED, "auth failed")):
        setup_lab("true", "all", answer)
        s = status(ADMIN)
        assert s["enabled"] and not s["available"] and not s["can_use"] and s["reason"] == why
        assert status(A)["reason"] == "unavailable"

def test_nothing_connects_when_disabled():
    setup_lab("false", "all")
    rid = new_rule()
    status(A), status(ADMIN), kali_lab(rid, A), kali_lab(rid, ADMIN)
    client.get(f"/rules/{rid}/validation", headers=A)
    assert client.post(f"/rules/{rid}/validate", headers=A).status_code == 200
    # the second guard: the SSH layer refuses too, whoever calls it
    for call in (lambda: kali.run(main.LAB_CONFIG, "echo"),
                 lambda: kali.tool(main.LAB_CONFIG, "manifest"),
                 lambda: sample_scan.dataset_test("rule r { condition: true }", "X",
                                                  main.LAB_CONFIG)):
        try:
            call()
            raise AssertionError("should refuse")
        except kali.LabDisabled:
            pass
    assert SSH == []

def test_kali_lab_endpoint_403_disabled_403_not_allowed_503_unreachable():
    setup_lab("false")
    rid = new_rule()
    for who in (A, ADMIN):
        r = kali_lab(rid, who)
        assert r.status_code == 403
        assert r.json()["detail"] == "Lab testing is not enabled on this server"
    assert audits("lab_denied")[-1] == {"environment": "kali-lab",
                                        "reason": "Lab testing is not enabled on this server"}
    setup_lab("true", "admin", TIMEOUT)
    r = kali_lab(rid, A)
    assert r.status_code == 403 and "administrators" in r.json()["detail"]
    assert "administrators" in audits("lab_denied")[-1]["reason"] and SSH == []
    r = kali_lab(rid, ADMIN)
    assert r.status_code == 503 and "can't be reached" in r.json()["detail"] and SSH
    assert audits("rule_validate_failed")[-1] == {"environment": "kali-lab",
                                                  "error": "unreachable"}
    setup_lab("true", "all", TIMEOUT)
    r = kali_lab(rid, A)
    assert r.status_code == 503 and r.json()["detail"] == lab.MSG_UNREACHABLE

# ── 2. checklist, approval, confidence ───────────────────────────────────────
UNAVAILABLE = ("Not available on this server — static validation only, "
               "confidence capped at medium")

def test_checklist_row_says_not_available():
    setup_lab("false")
    rid = new_rule()
    # lab off and no result: the row is left out (validation/lab_view.py)
    rows = client.get(f"/rules/{rid}/validation", headers=A).json()["checklist"]
    assert "kali_lab" not in {r["id"] for r in rows}
    setup_lab("true", "all")                # lab on, nothing known against it
    assert "not run yet" in kali_lab_row(rid)["reason"] and SSH == []
    ANSWER["now"] = TIMEOUT
    status(A)                               # the check fails
    assert kali_lab_row(rid)["reason"] == UNAVAILABLE

def store_result(rid, result):
    conn = main.get_db()
    rule = conn.execute("SELECT * FROM yara_rules WHERE id=?", (rid,)).fetchone()
    main.store_kali_lab_test(conn, rule, result, None)
    conn.commit()
    conn.close()

def test_stored_kali_lab_result_still_shows_with_the_lab_off():
    setup_lab("false")
    rid = new_rule()
    store_result(rid, {"status": "pass", "reason": "recall 80%", "dataset_family": "ZxLoader",
                       "metrics": {"tp": 8, "n_positive": 10, "recall": 0.8, "precision": 1.0,
                                   "fp_clean": 0, "fp_other": 0, "n_clean": 1500,
                                   "n_other": 120, "fpr_clean": 0.0, "fpr_other": 0.0}})
    v = client.post(f"/rules/{rid}/validate", headers=A).json()
    assert v["kali_lab"]["status"] == "pass" and v["kali_lab"]["metrics"]["recall"] == 0.8
    row = next(r for r in v["checklist"] if r["id"] == "kali_lab")
    assert row["status"] == "pass" and row["reason"] == "recall 80%"

def test_revalidate_and_approval_work_with_the_lab_off():
    setup_lab("false")
    rid = new_rule()
    v = client.post(f"/rules/{rid}/validate", headers=A)
    assert v.status_code == 200
    warn = {r["id"]: "Checked by hand; acceptable here." for r in v.json()["checklist"]
            if r["status"] == "warn"}
    # no lab: the lab rows are not warnings and need no justification
    assert "kali_lab" not in warn and "ubuntu_siem" not in warn
    r = client.post(f"/rules/{rid}/approve", headers=A,
                    json={"reviewed": True, "justifications": warn})
    assert r.status_code == 200, r.text
    logged = audits("rule_approve")[-1]
    assert "kali_lab" not in logged["warnings"]
    assert logged["lab_testing"]["available"] is False
    assert logged["lab_testing"]["rows_left_out"] == ["kali_lab", "ubuntu_siem"]

def test_confidence_is_never_high_without_a_lab_pass():
    setup_lab("false")
    rid = new_rule()
    # the best possible rule: everything the static checks can give
    original = main.analyze_rule
    async def verified(*a, **k):
        intel = await original(*a, **k)
        for s in intel["strings"]:
            s["tier"] = "strong"
            s["ti"] = {"verdict": "verified_family", "checked": True, "families": ["Zx"],
                       "sources": [], "notes": []}
        return intel
    main.analyze_rule = verified
    try:
        v = client.post(f"/rules/{rid}/validate", headers=A).json()
        assert v["report"]["confidence"]["level"] == "medium", v["report"]["confidence"]
        # the same rule reaches high once a Kali lab pass exists, so it really was the cap
        store_result(rid, {"status": "pass", "reason": "ok", "metrics": None})
        v = client.post(f"/rules/{rid}/validate", headers=A).json()
        assert v["report"]["confidence"]["level"] == "high", v["report"]["confidence"]
    finally:
        main.analyze_rule = original
    assert confidence.calibrate(n_strong_medium=9, ti_verified=9, benign_hits=0,
                                static_ok=True)[0] == "medium"

# ── 3. text reports only ─────────────────────────────────────────────────────
def _zip():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.txt", "hello")
    return b.getvalue()

FILLER = b" plain looking text so the old NUL-byte check alone would let it pass " * 20
BINARIES = {
    "MZ/PE": b"MZ\x90\x01\x03\x01\x04" + FILLER, "ELF": b"\x7fELF\x02\x01" + FILLER,
    "Mach-O": b"\xcf\xfa\xed\xfe" + FILLER, "Mach-O universal": b"\xca\xfe\xba\xbe" + FILLER,
    "ZIP": b"PK\x03\x04" + FILLER, "RAR": b"Rar!\x1a\x07\x01" + FILLER,
    "7z": b"7z\xbc\xaf\x27\x1c" + FILLER, "gzip": b"\x1f\x8b\x08" + FILLER,
    "CAB": b"MSCF\0\0\0\0" + FILLER, "OLE/MSI": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + FILLER,
    "PDF": b"%PDF-1.7\n" + FILLER,
}

def test_binaries_are_rejected_even_when_named_txt():
    for kind, data in BINARIES.items():
        for name in ("report.txt", "report.json"):
            before = len(audits("upload_rejected"))
            r = upload(name, data)
            assert r.status_code == 400 and r.json()["detail"] == REJECT_MESSAGE, (kind, r.text)
            logged = audits("upload_rejected")
            assert len(logged) == before + 1
            assert logged[-1]["detected_type"].startswith(kind), (kind, logged[-1])

def test_a_prefix_does_not_hide_a_binary():
    assert detect_binary_type(b"\xef\xbb\xbf\r\n " + BINARIES["PDF"]) == "PDF file"
    assert detect_binary_type(b"\n\n" + BINARIES["ELF"]) == "ELF executable"
    assert detect_binary_type(b"My report\n" * 50 + _zip()).startswith("ZIP")

def test_normal_reports_are_accepted():
    for data in (REPORT, b"MZ header found at offset 0 in the dropped file, see PE32 notes below\n",
                 b"The dropper is a PDF (%PDF-1.7) with a ZIP (PK) inside. 7z and Rar! seen.\n",
                 "Отчёт о вредоносном ПО: loader_zx81.exe\n".encode("utf-8")):
        assert detect_binary_type(data) is None, data
        assert upload(data=data).status_code == 200, data

# ── 4. logs and errors ───────────────────────────────────────────────────────
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIz"
LEAKS = [("Authorization: Bearer abcDEF123456789", "abcDEF123456789"),
         ("{'Authorization': 'Basic dXNlcjpwYXNz'}", "dXNlcjpwYXNz"),
         ("x-goog-api-key: goog-secret-1", "goog-secret-1"), ("Auth-Key=abuse-secret-2", "abuse-secret-2"),
         ("X-OTX-API-KEY: otx-secret-3", "otx-secret-3"),
         ("POST https://api.example/v1?key=url-secret-4&x=1", "url-secret-4"),
         ('{"password": "pass word 5"}', "pass word 5"), ("access_token=tok-secret-6", "tok-secret-6"),
         (f"token seen {JWT} here", JWT), ("AIza" + "B" * 35, "AIza" + "B" * 35),
         (f"ssh -i {KEY_PATH} {LAB_USER}@{HOST}", KEY_PATH), (f"connect to {HOST} port 22", HOST),
         ("Load key \"/home/me/.ssh/id_ed25519\": bad", "/home/me/.ssh/id_ed25519"),
         ("SECRET is " + os.environ["SECRET_KEY"], os.environ["SECRET_KEY"])]

def capture(logger_name, emit):
    """What a handler really writes for a log call, with the filter installed."""
    logger, stream = logging.getLogger(logger_name), io.StringIO()
    handler = logging.StreamHandler(stream)
    logger.addHandler(handler)
    level = logger.level
    logger.setLevel(logging.INFO)
    log_safety.install()
    try:
        emit(logger)
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)
    return stream.getvalue()

def test_log_filter_masks_every_kind_of_secret():
    for text, secret in LEAKS:
        out = capture("uvicorn.error", lambda lg: lg.info(text))
        assert secret not in out and "***" in out, (text, out)
        out = capture("httpx", lambda lg: lg.info("request: %s", text))      # as an argument
        assert secret not in out, (text, out)
        buf = io.StringIO()
        with redirect_stdout(buf):
            log_safety.log_line("[gemini] HTTP 400: " + text)
        assert secret not in buf.getvalue(), text

def test_child_loggers_and_tracebacks_are_masked_too():
    out = capture("smartyara_test", lambda lg: lg.getChild("child").info("token=child-secret-9"))
    assert "child-secret-9" not in out and "***" in out
    def boom(lg):
        try:
            raise RuntimeError(f"x-goog-api-key: trace-secret-8 at {HOST}")
        except RuntimeError:
            lg.exception("failed")
    out = capture("uvicorn.error", boom)
    assert "Traceback" in out and "trace-secret-8" not in out and HOST not in out

def test_access_log_keeps_its_fields_and_ordinary_lines_are_untouched():
    out = capture("uvicorn.access", lambda lg: lg.info(
        '%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET", "/x?key=abc-secret", "1.1", 200))
    assert out == '127.0.0.1:5000 - "GET /x?key=*** HTTP/1.1" 200\n'
    for line in ("[gemini] gemini-3.6-flash: HTTP 429 (attempt 2/3)",
                 "[rag] no knowledge-base rule scored >= 0.55; none used",
                 "Basic structure check passed", "[gemini] skipped: GEMINI_API_KEY not set",
                 "100% done", HOST + "9"):
        assert log_safety.mask(line) == line

def test_the_app_never_prints_unmasked():
    import ast
    with open(os.path.join(BACKEND, "main.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    assert [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
            and getattr(n.func, "id", "") == "print"] == []

def test_server_errors_show_no_traceback_path_or_secret():
    quiet = TestClient(main.app, raise_server_exceptions=False)
    original = main.lab.status
    def broken(*a):
        raise RuntimeError(f"C:\\app\\main.py {HOST} key={os.environ['SECRET_KEY']}")
    main.lab.status = broken
    try:
        r = quiet.get("/lab/status", headers=A)
    finally:
        main.lab.status = original
    assert r.status_code == 500 and set(r.json()) == {"detail"}
    no_lab_details(r.text)
    for bad in ("Traceback", "main.py", "RuntimeError", os.environ["SECRET_KEY"]):
        assert bad not in r.text
    def leaky(*a):
        raise main.HTTPException(status_code=400, detail=f"upstream said {os.environ['SECRET_KEY']}")
    main.lab.status = leaky
    try:
        r = quiet.get("/lab/status", headers=A)
    finally:
        main.lab.status = original
    assert r.status_code == 400 and r.json()["detail"] == "upstream said ***"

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
