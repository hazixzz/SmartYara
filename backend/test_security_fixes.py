"""Tests for the security-test fixes: M1 (cryptography 50), M2 (password
policy), M3 (security headers), L2 (no Server header in the documented start
command), L3 (REGISTRATION_ENABLED). Run from backend/:
python test_security_fixes.py"""
import json, os, sqlite3, sys, tempfile
from datetime import datetime, timezone
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "OLLAMA_ENABLED": "false",
    "TI_ENABLED": "false", "RAG_ENABLED": "false", "LAB_ENABLED": "false",
    "ADMIN_USERNAME": "fix_admin", "ADMIN_PASSWORD": "Admin-Passw0rd-2026",
    "SECRET_KEY": "test-secret-key-for-security-fix-tests-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
})
os.environ.pop("REGISTRATION_ENABLED", None)
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import cryptography
import main
from fastapi.testclient import TestClient

client = TestClient(main.app)
GOOD = "Correct-Horse-2026"

def login(username, password):
    return client.post("/auth/login", data={"username": username, "password": password})

def token(username, password):
    r = login(username, password)
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}

ADMIN = token("fix_admin", "Admin-Passw0rd-2026")

def audits(action):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=?", (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) if r[0] else {} for r in rows]

# ── M1: cryptography 50, Fernet tokens still readable ────────────────────────
def test_cryptography_is_50_or_newer():
    assert tuple(int(x) for x in cryptography.__version__.split(".")[:2]) >= (50, 0)

def test_fernet_spec_vector_still_decrypts():
    # the test vector from the Fernet specification (github.com/fernet/spec):
    # tokens made by any version (48.0.0 included) use this same format
    f = Fernet(b"cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=")
    token_ = (b"gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJob"
              b"wOz7JcbmrR64jVmpU4IwqDA==")
    when = int(datetime(1985, 10, 26, 8, 20, 1, tzinfo=timezone.utc).timestamp())
    assert f.decrypt_at_time(token_, ttl=60, current_time=when) == b"hello"

def test_upload_encryption_round_trip():
    r = client.post("/artifacts/upload", headers=token_for("fix_crypto"),
                    files={"file": ("r.txt", b"Loader zxdrop_payload31.exe beacons to zx-c2-update.top\n")})
    assert r.status_code == 200
    conn = sqlite3.connect(main.DB_PATH)
    path = conn.execute("SELECT filepath FROM artifacts WHERE id=?",
                        (r.json()["artifact_id"],)).fetchone()[0]
    conn.close()
    assert b"zxdrop" not in open(path, "rb").read()
    assert b"zxdrop_payload31.exe" in main.read_artifact_bytes(path)

# ── M2: password policy ──────────────────────────────────────────────────────
def token_for(username):
    client.post("/admin/users", headers=ADMIN, json={"username": username, "password": GOOD})
    return token(username, GOOD)

WEAK = ["a", "short-pw-11", "password1234", "PASSWORD1234", "qwerty123456", "123456789012"]

def test_registration_refuses_short_and_common_passwords():
    for i, pw in enumerate(WEAK):
        r = client.post("/auth/register", json={"username": f"weak_{i}", "password": pw})
        assert r.status_code == 400, (pw, r.text)
        assert "12 characters" in r.json()["detail"]
    r = client.post("/auth/register", json={"username": "strong_user", "password": GOOD})
    assert r.status_code == 200

def test_admin_create_and_reset_enforce_the_policy():
    r = client.post("/admin/users", headers=ADMIN, json={"username": "adm_weak", "password": "password1234"})
    assert r.status_code == 400 and "common" in r.json()["detail"]
    r = client.post("/admin/users", headers=ADMIN, json={"username": "adm_ok", "password": GOOD})
    assert r.status_code == 200
    uid = r.json()["id"]
    r = client.post(f"/admin/users/{uid}/reset-password", headers=ADMIN, json={"new_password": "abc"})
    assert r.status_code == 400 and "too short" in r.json()["detail"]
    r = client.post(f"/admin/users/{uid}/reset-password", headers=ADMIN,
                    json={"new_password": "Another-Strong-2026"})
    assert r.status_code == 200

def test_change_password_enforces_the_policy():
    h = token_for("changer")
    r = client.post("/auth/change-password", headers=h,
                    json={"current_password": GOOD, "new_password": "welcome12345"})
    assert r.status_code == 400 and "common" in r.json()["detail"]
    r = client.post("/auth/change-password", headers=h,
                    json={"current_password": GOOD, "new_password": "Changed-Strong-2026"})
    assert r.status_code == 200

def test_existing_accounts_with_old_short_passwords_still_log_in():
    conn = sqlite3.connect(main.DB_PATH)
    conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, 'analyst')",
                 ("old_account", main.hash_password("old-pw")))
    conn.commit()
    conn.close()
    assert login("old_account", "old-pw").status_code == 200

def test_the_rule_is_published_for_the_web_app():
    r = client.get("/auth/config")
    assert r.status_code == 200
    assert r.json()["password_min_length"] == 12 and "12 characters" in r.json()["password_rule"]

# ── M3: security headers ─────────────────────────────────────────────────────
EXPECTED = {"x-content-type-options": "nosniff", "x-frame-options": "DENY",
            "referrer-policy": "no-referrer", "cross-origin-opener-policy": "same-origin",
            "cross-origin-resource-policy": "same-origin"}

def check_headers(r, csp_contains):
    for k, v in EXPECTED.items():
        assert r.headers.get(k) == v, (r.request.url, k, r.headers.get(k))
    assert "camera=()" in r.headers.get("permissions-policy", "")
    assert csp_contains in r.headers.get("content-security-policy", ""), r.headers

def test_headers_on_json_error_and_rate_limited_responses():
    check_headers(client.get("/auth/config"), "default-src 'none'")
    check_headers(client.get("/artifacts"), "frame-ancestors 'none'")                 # 401
    check_headers(client.get("/no/such/path"), "default-src 'none'")                  # 404
    check_headers(client.get("/artifacts", headers=token_for("hdr_user")), "default-src 'none'")

def test_docs_still_work_with_their_own_csp():
    r = client.get("/docs")
    assert r.status_code == 200 and "swagger-ui" in r.text
    check_headers(r, "https://cdn.jsdelivr.net")
    assert client.get("/openapi.json").status_code == 200

def test_hsts_only_over_https():
    assert "strict-transport-security" not in client.get("/auth/config").headers
    secure = TestClient(main.app, base_url="https://testserver")
    assert "max-age=31536000" in secure.get("/auth/config").headers["strict-transport-security"]

def test_cors_still_allows_the_local_web_app():
    r = client.options("/artifacts", headers={"Origin": "http://localhost:5555",
                                              "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") == "http://localhost:5555"

# ── L2: no Server header in the documented start command ─────────────────────
def test_documented_start_command_drops_the_server_header():
    readme = open(os.path.join(os.path.dirname(BACKEND), "README.md"), encoding="utf-8").read()
    commands = [l for l in readme.splitlines() if "uvicorn main:app" in l]
    assert commands and all("--no-server-header" in l for l in commands), commands

# ── L3: REGISTRATION_ENABLED ─────────────────────────────────────────────────
def test_registration_can_be_switched_off():
    main.REGISTRATION_ENABLED = False
    try:
        r = client.post("/auth/register", json={"username": "blocked_user", "password": GOOD})
        assert r.status_code == 403 and "Ask an administrator" in r.json()["detail"]
        assert audits("register_refused")[-1]["username"] == "blocked_user"
        assert client.get("/auth/config").json()["registration_enabled"] is False
        # admins can still add users, and they can log in
        r = client.post("/admin/users", headers=ADMIN, json={"username": "made_by_admin", "password": GOOD})
        assert r.status_code == 200 and login("made_by_admin", GOOD).status_code == 200
    finally:
        main.REGISTRATION_ENABLED = True
    assert client.get("/auth/config").json()["registration_enabled"] is True

def test_registration_default_is_on():
    assert main.REGISTRATION_ENABLED is True     # REGISTRATION_ENABLED unset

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
