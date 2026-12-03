"""Show what RAG retrieves for each sample artifact, to calibrate RAG_MIN_SCORE.

Run from backend/ (needs Ollama with nomic-embed-text and rag/kb.sqlite):
  python eval/calibrate_rag.py                 # samples in eval/samples/
  python eval/calibrate_rag.py --top 5 --weight 0.3 --json out.json

For every artifact it prints the top N knowledge-base rules with their
cosine similarity, keyword overlap and final hybrid score, plus the terms
they share with the artifact, so you can judge which matches are relevant.
"""
import argparse, asyncio, json, os, sys, tempfile

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = tempfile.mkdtemp(prefix="smartyara_calibrate_")
# before importing main: keep the real DB and uploads untouched
os.environ["DB_PATH"] = os.path.join(_TMP, "calibrate.db")
os.environ["UPLOAD_DIR"] = os.path.join(_TMP, "uploads")
os.environ["ADMIN_PASSWORD"] = ""
sys.path.insert(0, BACKEND)
import main as app   # noqa: E402  (for the app's indicator extractor)
from rag import kb   # noqa: E402

def extract_indicators(text: str) -> list[dict]:
    return app.extract_indicators_regex(text)

async def calibrate(samples_dir: str, kb_path: str, ollama_url: str, top: int,
                    weight: float) -> list[dict]:
    retriever = kb.Retriever(kb_path)
    if not retriever.load():
        sys.exit(f"No knowledge base at {kb_path}; run rag/build_kb.py first")
    results = []
    for name in sorted(os.listdir(samples_dir)):
        path = os.path.join(samples_dir, name)
        if not os.path.isfile(path):
            continue
        text = open(path, encoding="utf-8", errors="ignore").read()
        indicators = extract_indicators(text)
        vector = (await kb.embed_async([kb.QUERY_PREFIX + kb.query_text(indicators, text)],
                                       ollama_url))[0]
        terms = kb.artifact_terms(indicators, text)
        hits = retriever.search(vector, top, 0.0, terms, weight)
        results.append({"artifact": name, "n_terms": len(terms), "hits": [
            {k: h[k] for k in ("name", "repository", "family", "cosine", "overlap", "score",
                               "shared_terms")} for h in hits]})
    return results

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--samples", default=os.path.join(BACKEND, "eval", "samples"))
    p.add_argument("--kb", default=kb.DEFAULT_KB_PATH)
    p.add_argument("--ollama-url", default=os.getenv("OLLAMA_URL", "http://127.0.0.1:11434"))
    p.add_argument("--top", type=int, default=5)
    p.add_argument("--weight", type=float, default=0.3, help="keyword-overlap weight")
    p.add_argument("--json", help="also save the results as JSON")
    args = p.parse_args(argv)
    results = asyncio.run(calibrate(args.samples, args.kb, args.ollama_url, args.top,
                                    args.weight))
    for r in results:
        print(f"\n### {r['artifact']}  ({r['n_terms']} artifact terms)")
        print("| # | Rule | Repository | Cosine | Overlap | Final | Shared terms |")
        print("|---|---|---|---|---|---|---|")
        for i, h in enumerate(r["hits"], 1):
            print(f"| {i} | {h['name']} | {h['repository']} | {h['cosine']:.3f} | "
                  f"{h['overlap']:.2f} | {h['score']:.3f} | "
                  f"{', '.join(h['shared_terms'][:5]) or '-'} |")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)

if __name__ == "__main__":
    main()
