"""Tests for the fixes after the Phase 2B review: Gemini fallback, RAG
prefixes / hybrid ranking / min score, relaxed conditions and code-set
rule names and meta. Run from backend/: python test_fixes_2b.py
Never calls Gemini, Ollama or the real knowledge base."""
import asyncio, json, os, sys, tempfile, time
from datetime import datetime
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"),
    "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "",
    "GEMINI_API_KEY": "",
    "SECRET_KEY": "test-secret-key-for-fixes-2b-tests-only-0123456789",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "ADMIN_PASSWORD": "",
    "RAG_ENABLED": "false",
})
sys.path.insert(0, BACKEND)
os.chdir(TMP)
import httpx
import main, rule_builder as rb
from rag import kb

ARTIFACT = ("CreateRemoteThread VirtualAllocEx WriteProcessMemory\n"
            "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater\n"
            "C:\\Users\\Public\\svchost32.exe\n"
            "http://malicious-update.top/payload.bin\n192.168.56.101\n")
INDICATORS = main.extract_indicators_regex(ARTIFACT)

def spec(strings, condition=None, **extra):
    base = {"rule_name": "Injector_Loader", "description": "test", "threat_level": "high",
            "tags": [], "rationale": "Strings unique to this artifact.",
            "strings": [{"id": f"s{i}", "kind": "text", "value": v} for i, v in enumerate(strings)],
            "condition": condition or {"type": "n_of", "n": 2}}
    base.update(extra)
    return base

# ── FIX 1: 503 on the primary model -> fallback model, quickly ───────────────
def test_overloaded_primary_moves_to_fallback_quickly():
    calls = []
    good = spec(["CreateRemoteThread", "malicious-update.top", "VirtualAllocEx"])

    async def fake_post(self, url, json=None, headers=None, timeout=None, **kw):
        model = url.split("/models/")[1].split(":")[0]
        calls.append(model)
        request = httpx.Request("POST", url)
        if model == "primary-model":
            return httpx.Response(503, json={"error": {"message": "overloaded"}},
                                  request=request)
        return httpx.Response(200, request=request, json={"candidates": [{"content": {
            "parts": [{"text": __import__("json").dumps(good)}]}}]})

    saved = (httpx.AsyncClient.post, main.GEMINI_API_KEY, main.GEMINI_MODEL,
             main.GEMINI_FALLBACK_MODEL)
    httpx.AsyncClient.post = fake_post
    main.GEMINI_API_KEY, main.GEMINI_MODEL = "test-key", "primary-model"
    main.GEMINI_FALLBACK_MODEL = "lite-model"
    try:
        started = time.monotonic()
        result = asyncio.run(main.generate_yara_rule("s.txt", INDICATORS, ARTIFACT,
                                                     providers=("gemini",), rag=False))
        elapsed = time.monotonic() - started
    finally:
        (httpx.AsyncClient.post, main.GEMINI_API_KEY, main.GEMINI_MODEL,
         main.GEMINI_FALLBACK_MODEL) = saved
    assert result.generated_by == "gemini:lite-model", result.generated_by
    # 2 attempts on the overloaded model (GEMINI_OVERLOAD_ATTEMPTS), then fallback
    assert calls == ["primary-model", "primary-model", "lite-model"], calls
    assert elapsed < 5, f"took {elapsed:.1f}s"

def test_fallback_keeps_its_reserved_time():
    """A primary model that times out may only use the budget minus the reserve."""
    deadlines = {}

    async def fake_call_gemini(model, system, prompt, deadline, schema=None):
        deadlines[model] = deadline - time.monotonic()
        return None, "timed out"

    saved = (main._call_gemini, main.GEMINI_API_KEY, main.GEMINI_MODEL,
             main.GEMINI_FALLBACK_MODEL, main.OLLAMA_ENABLED)
    main._call_gemini = fake_call_gemini
    main.GEMINI_API_KEY, main.GEMINI_MODEL = "test-key", "primary-model"
    main.GEMINI_FALLBACK_MODEL, main.OLLAMA_ENABLED = "lite-model", False
    try:
        asyncio.run(main.generate_yara_rule("s.txt", INDICATORS, ARTIFACT,
                                            providers=("gemini",), rag=False))
    finally:
        (main._call_gemini, main.GEMINI_API_KEY, main.GEMINI_MODEL,
         main.GEMINI_FALLBACK_MODEL, main.OLLAMA_ENABLED) = saved
    reserve = min(main.GEMINI_FALLBACK_RESERVE, main.GEMINI_TOTAL_BUDGET / 2)
    assert abs(deadlines["primary-model"] - (main.GEMINI_TOTAL_BUDGET - reserve)) < 1
    assert abs(deadlines["lite-model"] - main.GEMINI_TOTAL_BUDGET) < 1

if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_")]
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
