"""Build the RAG knowledge base of real YARA rules.

Examples (run from backend/):
  python rag/build_kb.py --limit 500                  # quick small KB from YARA-Forge core
  python rag/build_kb.py                              # all usable YARA-Forge core rules
  python rag/build_kb.py --exclude-family emotet,qakbot  # hold families out for evaluation
  python rag/build_kb.py --rules-dir path/to/signature-base/yara --limit 500

Steps: download (or read) the rule files, split them into single rules, parse
each with plyara, skip rules that don't compile on their own, then embed a
compact text of each rule with Ollama nomic-embed-text and store everything in
rag/kb.sqlite. Embedding is resumable: run the same command again after an
interruption and only the missing embeddings are computed.
"""
import argparse, io, json, os, re, sys, time, zipfile

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from rag import kb   # noqa: E402

DOWNLOAD_DIR = os.path.join(kb.RAG_DIR, "downloads")
YARAFORGE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
YARA_MODULES = ("pe", "elf", "math", "hash", "dotnet", "time", "string")
_RULE_START = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)")
_LICENSE_NONE = "NO LICENSE SET"

# ── Getting the rule files ───────────────────────────────────────────────────
def download_yaraforge(package: str) -> str:
    """Downloads the latest YARA-Forge package (once) and returns the .yar path."""
    target_dir = os.path.join(DOWNLOAD_DIR, f"yaraforge-{package}")
    for root, _, files in os.walk(target_dir):
        for f in files:
            if f.endswith(".yar"):
                print(f"[download] using cached {os.path.join(root, f)}")
                return os.path.join(root, f)
    # httpx only speaks http(s), so a URL from the API response can't point
    # at a local file
    release = httpx.get(YARAFORGE_API, timeout=30).raise_for_status().json()
    asset = next(a for a in release["assets"]
                 if a["name"] == f"yara-forge-rules-{package}.zip")
    url = asset["browser_download_url"]
    if not url.startswith("https://github.com/"):
        sys.exit(f"Unexpected download URL: {url}")
    print(f"[download] YARA-Forge {release['tag_name']} {asset['name']} "
          f"({asset['size'] // 1024} KB)")
    data = httpx.get(url, timeout=300, follow_redirects=True).raise_for_status().content
    zipfile.ZipFile(io.BytesIO(data)).extractall(target_dir)
    return download_yaraforge(package)

def rule_files(rules_dir: str) -> list[str]:
    paths = []
    for root, _, files in os.walk(rules_dir):
        paths += [os.path.join(root, f) for f in files if f.endswith((".yar", ".yara"))]
    return sorted(paths)

# ── Splitting and parsing ────────────────────────────────────────────────────
def split_rules(path: str) -> list[dict]:
    """Single rules from a file, with the repository and licence from
    YARA-Forge section headers (or the file name for other collections)."""
    repo, repo_url, license_text = os.path.basename(path), None, None
    in_license, rules, current = False, [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    for line in lines:
        if current is None:
            stripped = line.strip(" */\t")
            if line.lstrip().startswith(("/*", "*")):
                if stripped.startswith("Repository Name:"):
                    repo, repo_url, license_text = stripped.split(":", 1)[1].strip(), None, None
                elif stripped.startswith("Repository:"):
                    repo_url = stripped.split(":", 1)[1].strip()
                elif stripped == "LICENSE":
                    in_license = True
                elif in_license and stripped:
                    license_text, in_license = stripped, False
                continue
            m = _RULE_START.match(line)
            if m:
                current = {"name": m.group(1), "lines": [line], "repository": repo,
                           "repository_url": repo_url, "section_license": license_text,
                           "source_file": os.path.basename(path)}
                if line.rstrip().endswith("}") and line.count("{") == line.count("}"):
                    rules.append(current)   # one-line rule
                    current = None
            continue
        current["lines"].append(line)
        if line.rstrip() == "}":
            rules.append(current)
            current = None
    for r in rules:
        r["text"] = "\n".join(r.pop("lines"))
    return rules

def parse_rule(raw: dict) -> dict:
    """plyara fields for one rule; raises if it can't be parsed."""
    import plyara
    parsed = plyara.Plyara().parse_string(raw["text"])
    if len(parsed) != 1:
        raise ValueError("not exactly one rule")
    p = parsed[0]
    meta = {}
    for item in p.get("metadata", []):
        for k, v in item.items():
            meta.setdefault(k.lower(), str(v))
    family = meta.get("malware_family") or meta.get("family") or meta.get("malware")
    license_text = meta.get("license") or raw["section_license"]
    return {
        "name": p["rule_name"], "repository": raw["repository"],
        "repository_url": raw["repository_url"] or meta.get("source_url"),
        "license": license_text, "source_file": raw["source_file"],
        "description": meta.get("description"), "author": meta.get("author"),
        "family": family, "tags": " ".join(p.get("tags", [])),
        "strings": [{"name": s["name"], "value": s["value"], "type": s["type"]}
                    for s in p.get("strings", [])],
        "condition": " ".join(p.get("condition_terms", [])),
        "text": raw["text"],
    }

def compiles(text: str) -> bool:
    import yara
    from yara_safe import safe_compile
    try:
        safe_compile(source="\n".join(f'import "{m}"' for m in YARA_MODULES) + "\n" + text)
        return True
    except yara.Error:
        return False

def is_excluded(rule: dict, families: list[str]) -> bool:
    """Held-out families are matched broadly (name, family, tags, description,
    file), so a rule that merely mentions the family is excluded too. A family
    must not have another letter right before or after it: "emotet" matches
    Emotet_Loader and MAL_Emotet2 but not CreateRemoteThread (cr-emotet-hread)."""
    if not families:
        return False
    hay = " ".join(str(rule.get(k) or "") for k in
                   ("name", "family", "tags", "description", "source_file")).lower()
    return any(re.search(rf"(?<![a-z]){re.escape(f)}(?![a-z])", hay) for f in families)

def is_unlicensed(rule: dict) -> bool:
    return not rule["license"] or rule["license"].strip().upper() == _LICENSE_NONE

def select_rules(paths: list[str], *, exclude: list[str], include_unlicensed: bool,
                 limit: int) -> tuple[list[dict], dict]:
    stats = {"found": 0, "parse_error": 0, "compile_error": 0, "unlicensed": 0,
             "excluded_family": 0, "selected": 0}
    usable = []
    for path in paths:
        for raw in split_rules(path):
            stats["found"] += 1
            try:
                rule = parse_rule(raw)
            except Exception:
                stats["parse_error"] += 1
                continue
            if is_excluded(rule, exclude):
                stats["excluded_family"] += 1
                continue
            if not include_unlicensed and is_unlicensed(rule):
                stats["unlicensed"] += 1
                continue
            if not compiles(rule["text"]):
                stats["compile_error"] += 1   # e.g. depends on another rule
                continue
            usable.append(rule)
            if stats["found"] % 500 == 0:
                print(f"[parse] {stats['found']} rules read, {len(usable)} usable")
    if limit and len(usable) > limit:
        # spread the sample over the whole collection, not just the first file
        step = len(usable) / limit
        usable = [usable[int(i * step)] for i in range(limit)]
    stats["selected"] = len(usable)
    return usable, stats

# ── Building ─────────────────────────────────────────────────────────────────
def build(args) -> dict:
    exclude = [f.strip().lower() for f in (args.exclude_family or "").split(",") if f.strip()]
    if args.rules_dir:
        paths, source = rule_files(args.rules_dir), f"dir:{os.path.abspath(args.rules_dir)}"
    else:
        paths, source = [download_yaraforge(args.package)], f"yaraforge:{args.package}"
    config = json.dumps({"source": source, "limit": args.limit, "exclude_family": exclude,
                         "include_unlicensed": args.include_unlicensed,
                         "embed_model": args.model}, sort_keys=True)

    if args.rebuild and os.path.exists(args.kb):
        os.remove(args.kb)
    conn = kb.connect(args.kb)
    stored = conn.execute("SELECT value FROM meta WHERE key='config'").fetchone()
    if stored and stored[0] != config:
        conn.close()
        sys.exit("The existing knowledge base was built with different options:\n"
                 f"  {stored[0]}\nUse --rebuild to replace it.")
    started = time.time()
    if not stored:
        rules, stats = select_rules(paths, exclude=exclude,
                                    include_unlicensed=args.include_unlicensed, limit=args.limit)
        print(f"[parse] {json.dumps(stats)}")
        conn.executemany(
            "INSERT INTO rules (name, repository, repository_url, license, source_file, "
            "description, author, family, tags, strings_json, condition, text, embed_text) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(r["name"], r["repository"], r["repository_url"], r["license"], r["source_file"],
              r["description"], r["author"], r["family"], r["tags"], json.dumps(r["strings"]),
              r["condition"], r["text"], kb.compact_text(r)) for r in rules])
        conn.executemany("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                         [("config", config), ("parse_stats", json.dumps(stats)),
                          ("built_at", time.strftime("%Y-%m-%d %H:%M:%S"))])
        conn.commit()
    else:
        print("[resume] rules already parsed; embedding the remaining ones")

    todo = conn.execute("SELECT id, embed_text FROM rules WHERE embedding IS NULL "
                        "ORDER BY id").fetchall()
    total = conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
    done = total - len(todo)
    for i in range(0, len(todo), args.batch):
        batch = todo[i:i + args.batch]
        vectors = kb.embed_sync([kb.DOC_PREFIX + r["embed_text"] for r in batch],
                                args.ollama_url, args.model)
        conn.executemany("UPDATE rules SET embedding=?, dim=? WHERE id=?",
                         [(kb.to_blob(v), len(v), r["id"]) for r, v in zip(batch, vectors)])
        conn.commit()   # each batch is saved, so an interrupted build can resume
        done += len(batch)
        print(f"[embed] {done}/{total} ({time.time() - started:.0f}s)")
    seconds = round(time.time() - started, 1)
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('embed_seconds', ?)",
                 (str(seconds),))
    conn.commit()
    summary = {"rules": total, "seconds": seconds,
               "size_mb": round(os.path.getsize(args.kb) / 1024 / 1024, 1)}
    conn.close()
    print(f"[done] {json.dumps(summary)} -> {args.kb}")
    return summary

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--package", default="core", choices=["core", "extended", "full"],
                   help="YARA-Forge package to download (default: core)")
    p.add_argument("--rules-dir", help="use local .yar/.yara files instead of downloading")
    p.add_argument("--limit", type=int, default=0, help="keep at most N rules (0 = all)")
    p.add_argument("--exclude-family", help="comma-separated families to hold out")
    p.add_argument("--include-unlicensed", action="store_true",
                   help="also use rules whose repository states no licence")
    p.add_argument("--kb", default=kb.DEFAULT_KB_PATH, help="output SQLite file")
    p.add_argument("--rebuild", action="store_true", help="delete an existing KB first")
    p.add_argument("--batch", type=int, default=32, help="rules per embedding request")
    p.add_argument("--model", default=kb.EMBED_MODEL, help="Ollama embedding model")
    p.add_argument("--ollama-url", default=os.getenv("OLLAMA_URL", "http://127.0.0.1:11434"))
    return build(p.parse_args(argv))

if __name__ == "__main__":
    main()
