"""Knowledge base of real YARA rules for retrieval (RAG), and ATT&CK hints.

The KB is a SQLite file (rules table + float32 embedding BLOBs) built by
build_kb.py. Embeddings come from Ollama's nomic-embed-text; similarity is
cosine with numpy. Everything here fails soft: if Ollama or the KB is
missing, retrieval returns [] and the caller carries on without RAG.
"""
import json, os, re, sqlite3, time
from typing import Optional

import httpx
import numpy as np

RAG_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_KB_PATH = os.path.join(RAG_DIR, "kb.sqlite")
EMBED_MODEL = "nomic-embed-text"
# nomic-embed-text expects these task prefixes
DOC_PREFIX, QUERY_PREFIX = "search_document: ", "search_query: "
MAX_EMBED_TEXT = 1500

KB_SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL,
    repository     TEXT,           -- e.g. "Signature Base"
    repository_url TEXT,
    license        TEXT,
    source_file    TEXT,
    description    TEXT,
    author         TEXT,
    family         TEXT,
    tags           TEXT,           -- space separated
    strings_json   TEXT,           -- [{"name", "value", "type"}]
    condition      TEXT,
    text           TEXT NOT NULL,  -- the full rule
    embed_text     TEXT NOT NULL,
    embedding      BLOB,           -- float32, NULL until embedded
    dim            INTEGER
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

def connect(path: str = DEFAULT_KB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(KB_SCHEMA)
    return conn

def compact_text(rule: dict) -> str:
    """What gets embedded for a rule: its name, description, family, tags and
    string values (the parts that say what the rule is about)."""
    strings = [str(s.get("value", "")) for s in rule.get("strings", [])][:15]
    parts = [f"YARA rule {rule['name']}",
             rule.get("description") or "",
             f"Family: {rule['family']}" if rule.get("family") else "",
             f"Tags: {rule['tags']}" if rule.get("tags") else "",
             "Strings: " + " | ".join(strings) if strings else ""]
    return ". ".join(p for p in parts if p)[:MAX_EMBED_TEXT]

def embed_sync(texts: list[str], url: str, model: str = EMBED_MODEL,
               timeout: float = 120) -> list[list[float]]:
    r = httpx.post(f"{url}/api/embed", json={"model": model, "input": texts}, timeout=timeout)
    r.raise_for_status()
    return r.json()["embeddings"]

async def embed_async(texts: list[str], url: str, model: str = EMBED_MODEL,
                      timeout: float = 30) -> list[list[float]]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        r = await client.post(f"{url}/api/embed", json={"model": model, "input": texts})
    r.raise_for_status()
    return r.json()["embeddings"]

def to_blob(vector) -> bytes:
    return np.asarray(vector, dtype=np.float32).tobytes()

# ── Keyword overlap (the lexical half of the hybrid score) ───────────────────
# Too common in malware text to say anything about which family it is
GENERIC_TERMS = {
    "http", "https", "www", "exe", "dll", "windows", "microsoft", "software",
    "system32", "syswow64", "program", "files", "users", "public", "appdata",
    "local", "roaming", "temp", "currentversion", "hkey_local_machine",
    "hkey_current_user", "kernel32", "ntdll", "user32", "advapi32", "index",
    "payload", "update", "default", "config", "admin", "server", "client",
    # found by the calibration (eval/rag_calibration.md): they matched
    # unrelated rules, e.g. "cmd.exe" a Weblogic exploit tool and "updater"
    # an Android loader
    "cmd.exe", "documents", "tools", "updater", "result.txt", "explorer.exe",
    # APIs almost every Windows program uses
    "createprocess", "createfile", "readfile", "writefile", "closehandle",
    "loadlibrary", "loadlibraryex", "getprocaddress", "getmodulehandle",
    "virtualalloc", "virtualprotect", "sleep", "exitprocess", "openprocess",
}
MIN_TERM_LENGTH = 5
OVERLAP_SATURATION = 3      # this many shared terms = overlap score 1.0
# API-like words: CamelCase with 2+ capitals, e.g. VirtualAllocEx, GetAsyncKeyState
_API_WORD = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+\b")
_SPLIT = re.compile(r"[\\/:?&=\s\"'()\[\],;]+")

def _keep(term: str) -> bool:
    return len(term) >= MIN_TERM_LENGTH and term not in GENERIC_TERMS and not term.isdigit()

def artifact_terms(indicators: list[dict], text: str) -> set[str]:
    """Distinctive terms of an artifact: indicator values and their parts
    (domain, file name, registry key name) plus API names, lower-cased."""
    terms = set()
    for ind in indicators:
        value = str(ind.get("value", "")).lower().strip()
        if _keep(value):
            terms.add(value)
        terms.update(part for part in _SPLIT.split(value) if _keep(part))
    for api in _API_WORD.findall(text or ""):
        api = re.sub(r"(?<=[a-z])(A|W)$", "", api).lower()   # CreateProcessA -> createprocess
        if _keep(api):
            terms.add(api)
    return terms

def rule_blob(row) -> str:
    """Lower-cased text of a KB rule's strings, name, description and tags."""
    try:
        values = [str(s.get("value", "")) for s in json.loads(row["strings_json"] or "[]")
                  if s.get("type") != "byte"]
    except (TypeError, ValueError):
        values = []
    # plyara keeps strings escaped ("C:\\Users"); un-double the backslashes
    values = [v.replace("\\\\", "\\") for v in values]
    return " ".join(values + [row["name"] or "", row["description"] or "",
                              row["tags"] or ""]).lower()

def overlap_score(terms: set[str], blob: str) -> tuple[float, list[str]]:
    shared = sorted(t for t in terms if t in blob)
    return min(1.0, len(shared) / OVERLAP_SATURATION), shared

# ── Retrieval ────────────────────────────────────────────────────────────────
class Retriever:
    """Loads the embedded rules into memory once (reloaded if the KB file
    changes) and ranks them for a query by a hybrid score:
    (1 - w) * cosine similarity + w * keyword overlap."""

    def __init__(self, path: str = DEFAULT_KB_PATH):
        self.path = path
        self._mtime = None
        self.rows: list[dict] = []
        self.blobs: list[str] = []
        self.matrix: Optional[np.ndarray] = None

    def load(self) -> bool:
        if not os.path.exists(self.path):
            return False
        mtime = os.path.getmtime(self.path)
        if mtime == self._mtime and self.matrix is not None:
            return True
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT id, name, repository, license, family, description, tags, "
                            "strings_json, text, embedding FROM rules "
                            "WHERE embedding IS NOT NULL ORDER BY id").fetchall()
        conn.close()
        if not rows:
            return False
        matrix = np.vstack([np.frombuffer(r["embedding"], dtype=np.float32) for r in rows])
        norms = np.linalg.norm(matrix, axis=1, keepdims=True)
        self.matrix = matrix / np.where(norms == 0, 1, norms)
        self.rows = [{k: r[k] for k in ("id", "name", "repository", "license", "family", "text")}
                     for r in rows]
        self.blobs = [rule_blob(r) for r in rows]
        self._mtime = mtime
        return True

    def search(self, query_vector, top_k: int, min_score: float,
               terms: Optional[set[str]] = None, overlap_weight: float = 0.0) -> list[dict]:
        q = np.asarray(query_vector, dtype=np.float32)
        q = q / (np.linalg.norm(q) or 1)
        cosine = self.matrix @ q
        if terms and overlap_weight > 0:
            # keyword overlap only matters for rules that are at all close
            candidates = np.argsort(-cosine)[:max(200, top_k * 20)]
            scored = []
            for i in candidates:
                overlap, shared = overlap_score(terms, self.blobs[i])
                final = (1 - overlap_weight) * float(cosine[i]) + overlap_weight * overlap
                scored.append((final, i, overlap, shared))
        else:
            scored = [(float(cosine[i]), i, 0.0, [])
                      for i in np.argsort(-cosine)[:top_k]]
        scored.sort(key=lambda s: -s[0])
        return [dict(self.rows[i], score=round(final, 3), cosine=round(float(cosine[i]), 3),
                     overlap=round(overlap, 3), shared_terms=shared)
                for final, i, overlap, shared in scored[:top_k] if final >= min_score]

_retrievers: dict[str, Retriever] = {}

def query_text(indicators: list[dict], excerpt: str) -> str:
    """The search text for an artifact: its indicators plus a short excerpt."""
    inds = " | ".join(f"{i['type']}: {i['value']}" for i in indicators[:30])
    return f"Indicators: {inds}. Excerpt: {excerpt[:500]}"

async def retrieve(indicators: list[dict], excerpt: str, *, kb_path: str, ollama_url: str,
                   model: str = EMBED_MODEL, top_k: int = 3, min_score: float = 0.5,
                   overlap_weight: float = 0.3) -> tuple[list[dict], Optional[str]]:
    """(similar rules, reason RAG was skipped or None). Never raises.
    Each rule has score (the hybrid final score), cosine, overlap and
    shared_terms."""
    retriever = _retrievers.setdefault(kb_path, Retriever(kb_path))
    try:
        if not retriever.load():
            return [], f"knowledge base not found or empty at {kb_path} (run rag/build_kb.py)"
    except (sqlite3.Error, ValueError) as e:
        return [], f"knowledge base unreadable: {e}"
    try:
        vectors = await embed_async([QUERY_PREFIX + query_text(indicators, excerpt)],
                                    ollama_url, model)
    except (httpx.HTTPError, KeyError, ValueError) as e:
        return [], f"embedding failed ({type(e).__name__}); is Ollama running with {model}?"
    if len(vectors[0]) != retriever.matrix.shape[1]:
        return [], "embedding size doesn't match the knowledge base (rebuild it)"
    terms = artifact_terms(indicators, excerpt)
    return retriever.search(vectors[0], top_k, min_score, terms, overlap_weight), None

# ── ATT&CK hints ─────────────────────────────────────────────────────────────
_attack_map = None

def _load_attack_map() -> dict:
    global _attack_map
    if _attack_map is None:
        with open(os.path.join(RAG_DIR, "attack_map.json"), encoding="utf-8") as f:
            _attack_map = json.load(f)
    return _attack_map

def match_attack(indicators: list[dict], text: str) -> list[dict]:
    """ATT&CK techniques suggested by the APIs and strings in an artifact:
    [{"id", "name", "evidence"}], sorted by technique id."""
    amap = _load_attack_map()
    hay = "\n".join([text or ""] + [str(i.get("value", "")) for i in indicators])
    found = {}
    for api, (tid, name) in amap["apis"].items():
        if re.search(rf"\b{re.escape(api)}[AW]?\b", hay, re.I):
            found.setdefault(tid, {"id": tid, "name": name, "evidence": []})["evidence"].append(api)
    for entry in amap["strings"]:
        m = re.search(entry["pattern"], hay, re.I)
        if m:
            found.setdefault(entry["id"], {"id": entry["id"], "name": entry["name"],
                                           "evidence": []})["evidence"].append(m.group()[:60])
    return [found[k] for k in sorted(found)]
