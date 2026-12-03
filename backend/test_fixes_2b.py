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
    # Phase 2C: no real benign corpus or threat-intel calls in these tests
    "BENIGN_DIR": os.path.join(TMP, "no_benign_corpus"),
    "TI_ENABLED": "false",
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

# ── FIX 3a: over-strict conditions are relaxed ───────────────────────────────
SEVEN = ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "malicious-update.top",
         "192.168.56.101", "C:\\Users\\Public\\svchost32.exe", "payload.bin"]

def build(s, **kw):
    kw.setdefault("date", "2026-12-03")
    return rb.build_rule(s, INDICATORS, ARTIFACT, **kw)

def condition_of(rule_text):
    return rule_text.split("condition:")[1].strip().rstrip("}").strip()

def test_all_of_seven_is_relaxed_to_five_of_seven():
    for cond in ({"type": "n_of", "n": 7},
                 {"type": "expression", "expression": "all of them"},
                 {"type": "expression", "expression": " and ".join(f"$s{i}" for i in range(7))}):
        out = build(spec(SEVEN, cond))
        assert condition_of(out["rule_text"]) == "5 of them", (cond, out["rule_text"])
        assert out["relaxed"] and out["n_required"] == 5
        assert "relaxed from all of 7 to 5 of 7 so small variants still match" in out["rationale"]
        assert any("relaxed" in n for n in out["notes"])
    # 6 of 7 is also >= 80% and gets relaxed; 4 of 7 is left alone
    assert condition_of(build(spec(SEVEN, {"type": "n_of", "n": 6}))["rule_text"]) == "5 of them"
    out = build(spec(SEVEN, {"type": "n_of", "n": 4}))
    assert condition_of(out["rule_text"]) == "4 of them" and not out["relaxed"]

def test_all_of_three_or_four_stays_allowed():
    for strings in (SEVEN[:3], SEVEN[:4]):
        out = build(spec(strings, {"type": "n_of", "n": len(strings)}))
        assert condition_of(out["rule_text"]) == "all of them" and not out["relaxed"]

def test_relaxing_keeps_the_file_type_check_and_the_minimum_of_two():
    out = build(spec(SEVEN, {"type": "expression",
                             "expression": "uint16(0) == 0x5A4D and all of them"}))
    assert condition_of(out["rule_text"]) == "uint16 ( 0 ) == 0x5A4D and 5 of them"
    assert rb.max_required_strings(5) == 3 and rb.max_required_strings(4) is None
    assert rb.max_required_strings(5, ratio=0.1) == 2      # never below 2
    out = build(spec(SEVEN[:3], {"type": "n_of", "n": 1}))
    assert condition_of(out["rule_text"]) == "2 of them"   # minimum still enforced

# ── FIX 3b: rule name and meta are set by code ───────────────────────────────
def test_invented_date_is_removed_from_rule_name():
    out = build(spec(SEVEN[:3], rule_name="Loader_Injector_20230704"))
    assert out["rule_name"] == "Loader_Injector", out["rule_name"]
    assert any("20230704" in n for n in out["notes"])
    # a year that really appears in the artifact is kept
    kept = rb.clean_rule_name("Campaign_2024_Loader", "seen in campaign 2024", "x.txt")[0]
    assert kept == "Campaign_2024_Loader"

def test_generic_rule_names_are_replaced():
    for generic in ("MalwareArtifact_20230704", "rule", "Malware", "MalwareArtifact", "", "!!!"):
        out = build(spec(SEVEN[:3], rule_name=generic), fallback_name="sample_report.txt",
                    attack_techniques=["T1055", "T1106", "T1547.001"])
        assert out["rule_name"] == "SmartYARA_ProcessInjection_RunKey_sample_report", \
            (generic, out["rule_name"])
    long_name = build(spec(SEVEN[:3], rule_name="Very_" * 30 + "Long"))["rule_name"]
    assert len(long_name) <= 64 and not long_name.endswith("_")

def test_meta_is_set_by_code_and_escaped():
    out = build(spec(SEVEN[:3], description='Drops "svchost32.exe" to C:\\Users\nsecond line',
                     tags=["!!!", "loader"]),
                date="", generated_by="gemini:gemini-3.5-flash-lite")
    rule = out["rule_text"]
    today = datetime.now().strftime("%Y-%m-%d")
    assert f'date = "{today}"' in rule and 'author = "SmartYARA"' in rule
    assert 'generated_by = "gemini:gemini-3.5-flash-lite"' in rule and "version = 1" in rule
    assert 'description = "Drops \\"svchost32.exe\\" to C:\\\\Users\\nsecond line"' in rule
    import yara
    yara.compile(source=rule)
    assert main._fallback_yara("t.txt", INDICATORS[:3]).count("version = 1") == 1

# ── FIX 2: RAG prefixes, hybrid ranking, minimum score ───────────────────────
def test_query_and_document_prefixes_are_applied():
    from rag import build_kb
    seen = {}
    rules_dir = os.path.join(TMP, "rules")
    os.makedirs(rules_dir, exist_ok=True)
    with open(os.path.join(rules_dir, "r.yar"), "w") as f:
        f.write('rule Prefix_Test {\n    strings:\n        $a = "abcdef"\n    condition:\n'
                '        $a\n}\n')
    original_sync, original_async = kb.embed_sync, kb.embed_async
    kb.embed_sync = lambda texts, url, model=kb.EMBED_MODEL, timeout=120: \
        (seen.setdefault("docs", []).extend(texts), [[1.0, 0.0, 0.0] for _ in texts])[1]

    async def fake_async(texts, url, model=kb.EMBED_MODEL, timeout=30):
        seen.setdefault("queries", []).extend(texts)
        return [[1.0, 0.0, 0.0]]
    kb.embed_async = fake_async
    kb_path = os.path.join(TMP, "prefix_kb.sqlite")
    try:
        build_kb.main(["--rules-dir", rules_dir, "--kb", kb_path, "--include-unlicensed"])
        asyncio.run(kb.retrieve(INDICATORS, ARTIFACT, kb_path=kb_path, ollama_url="x",
                                min_score=0.0))
    finally:
        kb.embed_sync, kb.embed_async = original_sync, original_async
    assert seen["docs"] and all(t.startswith("search_document: ") for t in seen["docs"])
    assert seen["queries"] and all(t.startswith("search_query: ") for t in seen["queries"])

def make_kb(path, rules):
    conn = kb.connect(path)
    for name, strings, vec in rules:
        conn.execute("INSERT INTO rules (name, repository, strings_json, text, embed_text, "
                     "embedding, dim) VALUES (?,?,?,?,?,?,?)",
                     (name, "Test", json.dumps([{"name": "$a", "value": v, "type": "text"}
                                                for v in strings]),
                      f"rule {name} {{ condition: true }}", name, kb.to_blob(vec), 3))
    conn.commit()
    conn.close()

def test_hybrid_ranking_prefers_shared_keywords():
    path = os.path.join(TMP, "hybrid_kb.sqlite")
    make_kb(path, [
        # slightly closer by cosine, but shares nothing with the artifact
        ("Unrelated_Close", ["somethingelse", "otherstuff"], [1.0, 0.05, 0.0]),
        # a little further by cosine, but shares the C2 domain and two APIs
        ("Injector_Match", ["malicious-update.top", "CreateRemoteThread", "VirtualAllocEx"],
         [1.0, 0.15, 0.0]),
    ])
    r = kb.Retriever(path)
    assert r.load()
    terms = kb.artifact_terms(INDICATORS, ARTIFACT)
    assert {"malicious-update.top", "createremotethread", "virtualallocex"} <= terms
    assert "http" not in terms and "windows" not in terms     # generic words ignored
    cosine_only = r.search([1.0, 0.0, 0.0], top_k=2, min_score=0.0)
    assert cosine_only[0]["name"] == "Unrelated_Close"
    hybrid = r.search([1.0, 0.0, 0.0], top_k=2, min_score=0.0, terms=terms, overlap_weight=0.3)
    assert [h["name"] for h in hybrid] == ["Injector_Match", "Unrelated_Close"], hybrid
    top = hybrid[0]
    assert top["overlap"] == 1.0 and len(top["shared_terms"]) >= 3
    assert abs(top["score"] - (0.7 * top["cosine"] + 0.3 * top["overlap"])) < 0.002

def test_min_score_filters_low_scores():
    path = os.path.join(TMP, "minscore_kb.sqlite")
    make_kb(path, [("Close", ["malicious-update.top"], [1.0, 0.0, 0.0]),
                   ("Far", ["zzzzzz"], [0.0, 1.0, 0.0])])
    r = kb.Retriever(path)
    r.load()
    terms = kb.artifact_terms(INDICATORS, ARTIFACT)
    names = [h["name"] for h in r.search([1.0, 0.0, 0.0], 5, 0.5, terms, 0.3)]
    assert names == ["Close"], names
    assert r.search([0.0, 0.0, 1.0], 5, 0.5, terms, 0.3) == []   # nothing close enough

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
