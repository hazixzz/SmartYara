"""PDF report uploads: isolated text extraction, refusals, cleaning.
Run from backend/: python test_pdf_upload.py. Every PDF is generated here
(pdf_fixtures.py); no external files, no network."""
import json, os, sqlite3, sys, tempfile, textwrap, time
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
BENIGN_DIR = os.path.join(TMP, "benign")
os.makedirs(BENIGN_DIR)
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-pdf-upload-tests-0123456789abcdef",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "STRUCTURED_OUTPUT": "true", "STRING_TIERS": "true",
    "BENIGN_DIR": BENIGN_DIR, "TI_ENABLED": "false", "OLLAMA_ENABLED": "true",
    "LOGIN_RATE_LIMIT": "1000/minute", "REGISTER_RATE_LIMIT": "1000/minute",
    "UPLOAD_RATE_LIMIT": "1000/minute", "LAB_ENABLED": "false",
})
for k in ("PDF_MAX_PAGES", "PDF_TIMEOUT", "PDF_MAX_CHARS", "PDF_MEMORY_MB", "ALLOWED_EXTENSIONS"):
    os.environ.pop(k, None)
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import main
import nlp
import pdf_fixtures as fx
import pdf_text
from pdf_text.clean import clean_pages, clean_text
from intel import attack
from upload_check import NOT_A_PDF_MESSAGE, REJECT_MESSAGE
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
            "rule_name": "Quiet_Loader", "description": "test", "threat_level": "high",
            "rationale": "test", "target_family": "", "condition": {"type": "n_of", "n": 2},
            "strings": [{"id": "a", "kind": "text", "value": "qpine_host77.exe"},
                        {"id": "b", "kind": "text", "value": "Global\\QPine_Init_5521"},
                        {"id": "c", "kind": "text", "value": "cdn-assets-sync.top"}]}), ""
main._call_ollama = FakeOllama()
client = TestClient(main.app)

def login(username):
    client.post("/auth/register", json={"username": username, "password": "Test-Passw0rd-2026"})
    r = client.post("/auth/login", data={"username": username, "password": "Test-Passw0rd-2026"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}

A, B = login("alice_pdf"), login("bob_pdf")

def upload(name, data, headers=A):
    return client.post("/artifacts/upload", headers=headers, files={"file": (name, data)})

def audits(action):
    conn = sqlite3.connect(main.DB_PATH)
    rows = conn.execute("SELECT details FROM audit_logs WHERE action=? ORDER BY id",
                        (action,)).fetchall()
    conn.close()
    return [json.loads(r[0]) for r in rows]

def n_artifacts():
    conn = sqlite3.connect(main.DB_PATH)
    n = conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
    conn.close()
    return n

REPORT_PAGES = [
    ["QuietPine loader report", "The loader qpine_host77.exe beacons to hxxps://cdn-assets-",
     "sync[.]top/q/pine.ps1 for C2 and creates the mutex Global\\QPine_Init_5521.",
     "SHA-256 of the loader: 6f1e3c0a9b27d48e5a1f0c39e2d7b6a4",
     "8c1f05e9d3a7b2c6e8f4a1d0c9b3e7f2"],
    ["It contacts login.microsoftonline.com, which is a legitimate Microsoft service.",
     "Persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\QPineUpdate"],
]
REPORT_PDF = fx.make_pdf(REPORT_PAGES, header="ACME Threat Research", footer="TLP:CLEAR",
                         page_numbers=True)

def expect_refused(name, data, status, message, code=None):
    before_rej, before_art = len(audits("upload_rejected")), n_artifacts()
    r = upload(name, data)
    assert r.status_code == status, r.text
    assert r.json()["detail"] == message, r.json()["detail"]
    logged = audits("upload_rejected")
    assert len(logged) == before_rej + 1
    if code:
        assert logged[-1]["pdf_error"] == code and logged[-1]["pdf_limits"]
    assert n_artifacts() == before_art                  # nothing stored
    return logged[-1]

# ── end to end ───────────────────────────────────────────────────────────────
def test_text_pdf_end_to_end():
    r = upload("quietpine_report.pdf", REPORT_PDF)
    assert r.status_code == 200, r.text
    aid = r.json()["artifact_id"]
    d = client.get(f"/artifacts/{aid}/rule", headers=A).json()
    assert d["artifact"]["source_type"] == "pdf" and d["artifact"]["pdf_pages"] == 2
    values = {(i["type"], i["value"]): i for i in d["indicators"]}
    assert ("url", "https://cdn-assets-sync.top/q/pine.ps1") in values     # rejoined + refanged
    assert ("hash", "6f1e3c0a9b27d48e5a1f0c39e2d7b6a48c1f05e9d3a7b2c6e8f4a1d0c9b3e7f2") in values
    assert values[("domain", "login.microsoftonline.com")]["context"] == "benign"
    t = client.get(f"/artifacts/{aid}/text", headers=A).json()
    assert t["source_type"] == "pdf" and "ACME Threat Research" not in t["text"]
    assert "Page 1 of 2" not in t["text"] and "hxxps://cdn-assets-sync[.]top" in t["text"]
    assert client.get(f"/artifacts/{aid}/text", headers=B).status_code == 404
    # the original PDF and the extracted text are both encrypted at rest
    conn = sqlite3.connect(main.DB_PATH)
    fp, tp = conn.execute("SELECT filepath, text_path FROM artifacts WHERE id=?", (aid,)).fetchone()
    conn.close()
    for path in (fp, tp):
        raw = open(path, "rb").read()
        assert b"%PDF" not in raw and b"cdn-assets" not in raw
    assert main.read_artifact_bytes(fp) == REPORT_PDF
    entry = audits("upload")[-1]
    assert entry["source_type"] == "pdf" and entry["pdf_pages"] == 2
    assert any("timeout" in l for l in entry["pdf_limits"])
    if os.name == "nt":
        assert any("Windows Job Object: memory" in l for l in entry["pdf_limits"])

def test_rule_reanalysis_uses_the_extracted_text():
    aid = upload("again.pdf", REPORT_PDF).json()["artifact_id"]
    conn = main.get_db()
    rid = conn.execute("SELECT id FROM yara_rules WHERE artifact_id=?", (aid,)).fetchone()[0]
    _, text = main._rule_context(conn, rid)
    conn.close()
    assert "qpine_host77.exe" in text and not text.startswith("%PDF")

def test_javascript_and_embedded_file_give_text_only():
    pdf = fx.with_extras(REPORT_PDF, javascript="app.alert('ATTACK-JS-MARKER')",
                         attachment=("dropper.txt", b"ATTACHMENT-ONLY-MARKER evil-attach.top"))
    got = pdf_text.extract(pdf)
    assert "qpine_host77.exe" in got.text
    assert "ATTACK-JS-MARKER" not in got.text and "ATTACHMENT-ONLY-MARKER" not in got.text
    r = upload("with_js.pdf", pdf)
    assert r.status_code == 200
    assert not any("evil-attach" in str(i["value"]) for i in r.json()["indicators"])

# ── refusals ─────────────────────────────────────────────────────────────────
def test_encrypted_pdf_is_refused():
    expect_refused("locked.pdf", fx.with_extras(REPORT_PDF, password="secret"), 422,
                   "This PDF is encrypted (password-protected). Remove the protection and "
                   "upload it again.", "encrypted")

def test_too_many_pages_is_refused():
    os.environ["PDF_MAX_PAGES"] = "5"
    try:
        expect_refused("long.pdf", fx.make_pdf([["page text with words"]] * 6), 422,
                       "This PDF has 6 pages; the limit is 5 (PDF_MAX_PAGES).", "too_many_pages")
    finally:
        os.environ.pop("PDF_MAX_PAGES")

def test_scanned_pdf_without_text_is_refused():
    expect_refused("scan.pdf", fx.image_only_pdf(3), 422,
                   "This PDF has no text layer (scanned). OCR isn't supported.", "no_text")

HANG = "import sys, time\nsys.stdin.buffer.read()\ntime.sleep(120)\n"
GREEDY = textwrap.dedent("""
    import sys, json
    sys.path.insert(0, {worker_dir!r})
    from worker import _limit_self
    sys.stdin.buffer.read()
    _limit_self(int(sys.argv[3]), int(sys.argv[4]))
    block = bytearray(800 * 1024 * 1024)          # far over the memory limit
    sys.stdout.write(json.dumps({{"ok": True, "pages": ["x" * 100], "n_pages": 1}}))
""")

def script(body: str) -> str:
    path = os.path.join(TMP, f"worker_{abs(hash(body))}.py")
    with open(path, "w") as f:
        f.write(body)
    return path

def test_a_hanging_extractor_is_killed_and_reported():
    t0 = time.time()
    try:
        pdf_text.extract(REPORT_PDF, timeout=2, worker=script(HANG))
        assert False
    except pdf_text.PdfRejected as e:
        assert e.code == "timeout" and "longer than 2 s" in e.message
    assert time.time() - t0 < 15
    # through the upload: refused with a message and audited
    saved = pdf_text.WORKER
    pdf_text.WORKER, os.environ["PDF_TIMEOUT"] = script(HANG), "2"
    try:
        expect_refused("hang.pdf", REPORT_PDF, 422,
                       "Reading this PDF took longer than 2 s; it was stopped. Upload a smaller "
                       "or simpler PDF.", "timeout")
    finally:
        pdf_text.WORKER = saved
        os.environ.pop("PDF_TIMEOUT")

def test_memory_limit_stops_a_greedy_extractor():
    worker = script(GREEDY.format(worker_dir=os.path.join(BACKEND, "pdf_text")))
    try:
        pdf_text.extract(REPORT_PDF, memory_mb=128, worker=worker)
        assert False, "the memory limit was not enforced"
    except pdf_text.PdfRejected as e:
        assert e.code == "resource_limit"

def test_pdf_extension_without_pdf_header_is_refused():
    expect_refused("notes.pdf", b"Just some text pretending to be a PDF.\n" * 5, 400,
                   NOT_A_PDF_MESSAGE)
    # the header must be at byte 0 (no polyglot with junk in front)
    expect_refused("polyglot.pdf", b"junk\n" + REPORT_PDF, 400, NOT_A_PDF_MESSAGE)

def test_exe_renamed_pdf_is_refused():
    entry = expect_refused("invoice.pdf", b"MZ\x90\x00\x03\x00\x00\x00" + b"\0" * 200, 400,
                           REJECT_MESSAGE)
    assert entry["detected_type"] == "MZ/PE executable"
    assert REJECT_MESSAGE == ("Text reports (.txt, .log, .json, .csv, .xml, .md) and PDF reports "
                              "are accepted. Don't upload malware samples or executables.")

def test_other_binaries_stay_rejected():
    for name, data in (("a.zip", b"PK\x03\x04" + b"x" * 100), ("a.exe", b"MZ\x90\0" * 10)):
        assert upload(name, data).status_code == 400
    # a PDF under a text extension is still a binary upload
    assert upload("report.txt", REPORT_PDF).json()["detail"] == REJECT_MESSAGE

# ── cleaning ─────────────────────────────────────────────────────────────────
def test_iocs_split_across_lines_are_rejoined():
    pages = ["The loader beacons to hxxps://cdn-assets-\nsync[.]top/q/pine.ps1 every minute.\n"
             "Payload from http://203.0.113.9/dl/\nstage2.bin today.\n"
             "Hash 6f1e3c0a9b27d48e5a1f0c39e2d7b6a4\n8c1f05e9d3a7b2c6e8f4a1d0c9b3e7f2 seen.\n"
             "C2 host update-\ncheck[.]top and evil[\n.]com.\n"
             "Path C:\\Users\\Public\\\nsvc_host32.exe was dropped.\n"
             "The implant exfil-\ntrates data.\n"]
    text = clean_pages(pages)
    for want in ("hxxps://cdn-assets-sync[.]top/q/pine.ps1", "http://203.0.113.9/dl/stage2.bin",
                 "6f1e3c0a9b27d48e5a1f0c39e2d7b6a48c1f05e9d3a7b2c6e8f4a1d0c9b3e7f2",
                 "update-check[.]top", "evil[.]com", "C:\\Users\\Public\\svc_host32.exe",
                 "exfiltrates"):
        assert want in text, (want, text)
    found = {(i["type"], i["value"]) for i in nlp.extract_sync(text, mode="spacy")["indicators"]}
    assert ("url", "https://cdn-assets-sync.top/q/pine.ps1") in found
    assert ("domain", "update-check.top") in found and ("domain", "evil.com") in found

def test_sentences_are_not_glued_together():
    text = clean_pages(["Traffic went to evil[.]com.\nThe next sentence starts here.\n"])
    assert "evil[.]com.\nThe next" in text
    # one URL per line stays one URL per line; a "---" divider isn't a hyphen;
    # a command switch isn't a path
    text = clean_pages(["URLs:\nhttp://a-one.top/x\nhttp://b-two.top/y\n--- log ---\n"
                        "vssadmin delete shadows /all /quiet\ncmd.exe /c whoami\n"])
    assert "http://a-one.top/x\nhttp://b-two.top/y\n--- log ---\nvssadmin" in text
    assert "/quiet\ncmd.exe /c whoami" in text

def test_a_wrapped_command_line_is_continued_with_a_space():
    text = clean_pages(['schtasks /create /tn "Sync" /tr\n"C:\\ProgramData\\s.exe" /sc onlogon\n'])
    assert 'schtasks /create /tn "Sync" /tr "C:\\ProgramData\\s.exe" /sc onlogon' in text

def test_defanged_url_survives_cleaning():
    text = clean_text("C2: hxxp://bad-host[.]ru/gate.php (also 1.2.3[.]4)\n")
    assert "hxxp://bad-host[.]ru/gate.php" in text and "1.2.3[.]4" in text

def test_headers_footers_page_numbers_and_unicode():
    topics = ["the loader", "the network traffic", "persistence", "the ransom note"]
    pages = [f"ACME Report 2026\nThis section describes {t}.\nIt has a few lines of body "
             f"text.\nThe de\ufb01ned \u201cC2\u201d for {t} is listed below.\n"
             f"Confidential - page {k}\n{k}" for k, t in enumerate(topics, 1)]
    text = clean_pages(pages)
    assert "ACME Report" not in text and "Confidential" not in text
    assert not any(line.strip().isdigit() for line in text.splitlines())
    assert 'The defined "C2" for persistence' in text and "describes the network traffic" in text
    assert clean_text("a\u200bb\u00adc\ufeff d\u00a0e") == "abc d e\n"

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
