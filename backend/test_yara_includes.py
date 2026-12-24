"""YARA include directives can't read local files (security fix).
Run from backend/: python test_yara_includes.py (or pytest)."""
import ast, json, os, sqlite3, sys, tempfile
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-yara-include-tests-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "VALIDATE_RATE_LIMIT": "1000/minute",
    "LAB_ENABLED": "true", "LAB_ACCESS": "all",
    "KALI_HOST": "192.168.150.30", "KALI_USER": "t", "KALI_SSH_KEY": "C:/nokey",
    "LAB_SUBNET": "192.168.150.0/24",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import main, yara, yara_safe
from intel import attack
from validation import benign_scan, sample_scan, static_validation
from fastapi.testclient import TestClient

attack._index_cache[attack.INDEX_PATH] = {"attack_version": "test", "software": {},
                                          "techniques": {}}
with open(os.path.join(BENIGN_DIR, "clean0.dll"), "wb") as f:
    f.write(b"MZ" + b"\0" * 100 + b"harmless text")
main.BENIGN = benign_scan.BenignCorpus(BENIGN_DIR, main.DB_PATH)

# a "server file" the attacker wants to read
MARKER = "TOPSECRETMARKER_7f3a"
SECRET_FILE = os.path.join(TMP, "server_secret.txt").replace("\\", "/")
with open(SECRET_FILE, "w") as f:
    f.write(MARKER + " line one\n")
INCLUDE_RULE = f'include "{SECRET_FILE}"\nrule r {{ strings: $a = "loader_zx81.exe" condition: $a }}'
LEAKS = (MARKER, "server_secret", TMP.replace("\\", "/"), TMP)

class FakeOllama:
    async def __call__(self, model, system, prompt, schema=None):
        return json.dumps({
            "rule_name": "ZxLoader_Injector", "description": "test loader",
            "threat_level": "high", "rationale": "test", "target_family": "",
            "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": "a", "kind": "text", "value": "loader_zx81.exe"},
                        {"id": "b", "kind": "text", "value": "Global\\ZxMutex_9917"},
                        {"id": "c", "kind": "text", "value": "zx-c2-update.top"}]}), ""
main._call_ollama = FakeOllama()
client = TestClient(main.app)
REPORT = (b"Sandbox report. File type: PE32 executable\nProcess: loader_zx81.exe\n"
          b"Mutex: Global\\ZxMutex_9917\nGET http://zx-c2-update.top/gate.php\n")

def login(name):
    client.post("/auth/register", json={"username": name, "password": "Test-Passw0rd-2026"})
    r = client.post("/auth/login", data={"username": name, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A = login("alice_inc")

def new_rule():
    r = client.post("/artifacts/upload", headers=A, files={"file": ("r.txt", REPORT)})
    assert r.status_code == 200, r.text
    return r.json()["rule_id"]

def no_leak(text):
    for leak in LEAKS:
        assert leak not in text, f"{leak!r} leaked: {text[:300]}"

def plant(rid, text):
    """As if an include rule had been stored before the fix (DB only)."""
    conn = sqlite3.connect(main.DB_PATH)
    conn.execute("UPDATE yara_rules SET rule_text=?, is_valid=1 WHERE id=?", (text, rid))
    conn.execute("UPDATE rule_versions SET rule_text=? WHERE rule_id=? AND version=1",
                 (text, rid))
    conn.commit()
    conn.close()

# ── the libraries themselves ─────────────────────────────────────────────────
def test_the_unprotected_compilers_really_leak():
    """Shows the problem is real, so the tests below test something."""
    try:
        yara.compile(source=INCLUDE_RULE)
        raise AssertionError("expected an error")
    except yara.Error as e:
        assert "server_secret" in str(e)                 # yara-python names the file
    import yara_x
    try:
        yara_x.Compiler().add_source(INCLUDE_RULE)
        raise AssertionError("expected an error")
    except Exception as e:
        assert MARKER in str(e)                          # YARA-X prints its content

def test_safe_compilers_never_read_the_file():
    for compile_ in (lambda: yara_safe.safe_compile(source=INCLUDE_RULE),
                     lambda: yara_safe.safe_compile(sources={"ns": INCLUDE_RULE})):
        try:
            compile_()
            raise AssertionError("expected an error")
        except yara.SyntaxError as e:
            assert str(e) == "include directives are not allowed"
    # without the up-front check the switch alone also blocks it
    try:
        yara.compile(source=INCLUDE_RULE, includes=False)
    except yara.SyntaxError as e:
        no_leak(str(e))
    try:
        yara_safe.yara_x_compiler().add_source(INCLUDE_RULE)
        raise AssertionError("expected an error")
    except Exception as e:
        assert MARKER not in str(e) and "includes are disabled" in str(e)
    for status, reason, *_ in (static_validation.compile_yara_python(INCLUDE_RULE),
                               static_validation.compile_yara_x(INCLUDE_RULE)):
        assert status == "fail" and "include directives are not allowed" in reason
        no_leak(reason)
    assert main.validate_yara(INCLUDE_RULE) == (False, "include directives are not allowed")

def test_include_detection_ignores_strings_comments_and_regexes():
    for text in (INCLUDE_RULE, 'include"x"\nrule r { condition: true }',
                 '  include   "a.yar"', 'rule a { condition: true } include "b"',
                 '/* note */ include "x"\nrule r { condition: true }'):
        assert yara_safe.has_include(text), text
    for text in ('rule r { strings: $a = "include \\"x\\"" condition: $a }',
                 'rule r { strings: $a = /include "x"/ condition: $a }',
                 '// include "x"\nrule r { condition: true }',
                 '/* include "x" */ rule r { condition: true }',
                 'rule include_test { strings: $include = "x" condition: $include }',
                 'rule r { meta: description = "uses include \\"stdio.h\\"" condition: true }'):
        assert not yara_safe.has_include(text), text
        if "rule" in text:
            yara_safe.safe_compile(source=text)      # still a normal, valid rule

def test_errors_carry_no_file_name():
    assert yara_safe.clean_error("C:/x/y/rules.yar(3): syntax error") == "line 3: syntax error"
    assert yara_safe.clean_error("line 2: undefined string") == "line 2: undefined string"
    ok, msg = main.validate_yara("rule r { condition: $nope }")
    assert not ok and msg.startswith("line 1:")

# ── through the API ──────────────────────────────────────────────────────────
def test_edit_with_include_is_rejected_and_nothing_leaks():
    rid = new_rule()
    for text in (INCLUDE_RULE, "// comment\n" + INCLUDE_RULE):
        r = client.put(f"/rules/{rid}", headers=A, json={"rule_text": text})
        assert r.status_code == 422 and r.json()["detail"] == "include directives are not allowed"
        no_leak(r.text)
    versions = client.get(f"/rules/{rid}/versions", headers=A).json()
    assert len(versions) == 1                             # nothing was saved

def test_stored_include_rule_cannot_be_validated_approved_restored_or_exported():
    rid = new_rule()
    plant(rid, INCLUDE_RULE)
    calls = [client.post(f"/rules/{rid}/validate", headers=A),
             client.post(f"/rules/{rid}/validate?environment=kali-lab", headers=A),
             client.post(f"/rules/{rid}/approve", headers=A,
                         json={"reviewed": True, "justifications": {}})]
    for r in calls:
        assert r.status_code == 422 and r.json()["detail"] == "include directives are not allowed", r.text
        no_leak(r.text)
    for path in (f"/rules/{rid}/validation", f"/rules/{rid}/intel", f"/rules/{rid}/versions/1"):
        r = client.get(path, headers=A)
        assert MARKER not in r.text, path                # the rule's own text is the user's
    # an approved include rule (from before the fix) can't be exported
    conn = sqlite3.connect(main.DB_PATH)
    conn.execute("UPDATE yara_rules SET status='approved' WHERE id=?", (rid,))
    conn.commit()
    conn.close()
    r = client.get(f"/rules/{rid}/export", headers=A)
    assert r.status_code == 422
    no_leak(r.text)

def test_restore_of_an_include_version_is_rejected():
    rid = new_rule()
    good = client.get(f"/rules/{rid}/versions/1", headers=A).json()["rule_text"]
    edited = good.replace("and 2 of them", "and 1 of them") if "and 2 of them" in good \
        else good + "\n"
    assert client.put(f"/rules/{rid}", headers=A, json={"rule_text": edited}).status_code == 200
    conn = sqlite3.connect(main.DB_PATH)
    conn.execute("UPDATE rule_versions SET rule_text=? WHERE rule_id=? AND version=1",
                 (INCLUDE_RULE, rid))
    conn.commit()
    conn.close()
    r = client.post(f"/rules/{rid}/versions/1/restore", headers=A)
    assert r.status_code == 422 and r.json()["detail"] == "include directives are not allowed"
    no_leak(r.text)
    assert len(client.get(f"/rules/{rid}/versions", headers=A).json()) == 2

def test_model_output_with_include_is_not_accepted():
    # in front of the rule: the cleaner already cuts it off
    text, problem = main._accept_raw_rule(INCLUDE_RULE)
    assert not yara_safe.has_include(text) and problem is None
    # between two rules it stays in, so the rule is refused
    between = ('rule a { strings: $a = "loader_zx81.exe" condition: $a }\n'
               f'include "{SECRET_FILE}"\n'
               'rule b { strings: $b = "zx-c2-update.top" condition: $b }')
    text, problem = main._accept_raw_rule(between)
    assert yara_safe.has_include(text)
    assert problem == "rule did not compile: include directives are not allowed"
    no_leak(problem)

def test_lab_and_scanners_refuse_include_rules():
    try:
        sample_scan.dataset_test(INCLUDE_RULE, "X")
        raise AssertionError("should refuse")
    except ValueError as e:
        assert str(e) == "include directives are not allowed"
    for scan in (lambda: sample_scan.scan_samples(INCLUDE_RULE, BENIGN_DIR),
                 lambda: benign_scan.scan_rule(INCLUDE_RULE, BENIGN_DIR)):
        try:
            scan()
            raise AssertionError("should refuse")
        except yara.SyntaxError as e:
            no_leak(str(e))
    sys.path.insert(0, os.path.join(BACKEND, "eval", "dataset"))
    import kali_tool
    kali_tool.SHM = TMP          # /dev/shm on Kali; the check runs before yara is called
    path = os.path.join(TMP, "lab_rule.yar")
    with open(path, "w") as f:
        f.write(INCLUDE_RULE)
    good, bad = kali_tool._check_rules([{"ns": "r", "path": path}])
    assert good == [] and bad == [{"ns": "r", "error": "include directives are not allowed"}]

# ── nothing compiles YARA around the helper ──────────────────────────────────
def test_every_compile_goes_through_the_helper():
    found = []
    for root, dirs, files in os.walk(BACKEND):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", "benign_corpus", "uploads",
                                                "downloads", "out", "cache")]
        for name in files:
            if not name.endswith(".py") or name.startswith("test_") or name == "yara_safe.py":
                continue
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                        isinstance(node.func.value, ast.Name) and \
                        (node.func.value.id, node.func.attr) in (("yara", "compile"),
                                                                 ("yara_x", "Compiler")):
                    found.append(f"{os.path.relpath(path, BACKEND)}:{node.lineno}")
    assert found == [], f"compile YARA through yara_safe instead: {found}"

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
