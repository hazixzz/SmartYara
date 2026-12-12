"""Test rules and strings against a folder of clean (benign) files.

BenignCorpus(folder) reads the folder (and its manifest.json if
eval/make_benign_corpus.py made it). It offers:
  string_hits(values)  in how many clean files each string appears (ascii or
                       wide, case-insensitive), cached in benign_cache
  scan_rule(rule_text) which clean files a rule matches (false positives)
Both are reused by the automated checklist (3A) and the SIEM lab (3B).
Scans use per-file timeouts and never raise for unreadable files.
"""
import hashlib, json, os, sqlite3, time
from typing import Optional

import yara

from yara_safe import safe_compile

BENIGN_CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS benign_cache (
    value      TEXT NOT NULL,       -- the string, lower-cased
    corpus_sig TEXT NOT NULL,       -- which corpus (changes when files change)
    hits       INTEGER NOT NULL,    -- clean files containing it
    files      INTEGER NOT NULL,    -- clean files scanned
    checked_at REAL NOT NULL,
    PRIMARY KEY (value, corpus_sig)
);
"""
SCAN_TIMEOUT = 10        # seconds per file
MAX_STRINGS_PER_PASS = 400

def _escape(s: str) -> str:
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
    return "".join(out)

class BenignCorpus:
    def __init__(self, folder: Optional[str], cache_db: Optional[str] = None):
        self.folder = folder
        self.cache_db = cache_db
        self.files: list[str] = []
        self.signature = ""
        if folder and os.path.isdir(folder):
            manifest = os.path.join(folder, "manifest.json")
            if os.path.exists(manifest):
                with open(manifest, encoding="utf-8") as f:
                    entries = json.load(f).get("files", [])
                self.files = [os.path.join(folder, e["name"]) for e in entries
                              if os.path.exists(os.path.join(folder, e["name"]))]
            else:
                self.files = sorted(os.path.join(folder, n) for n in os.listdir(folder)
                                    if os.path.isfile(os.path.join(folder, n)))
            sig = hashlib.sha256()
            for p in self.files:
                sig.update(f"{os.path.basename(p)}:{os.path.getsize(p)}\n".encode())
            self.signature = sig.hexdigest()[:16]

    @property
    def available(self) -> bool:
        return bool(self.files)

    # ── string commonality ──────────────────────────────────────────────────
    def _cached(self, values: list[str]) -> dict[str, int]:
        if not self.cache_db:
            return {}
        conn = sqlite3.connect(self.cache_db)
        try:
            conn.executescript(BENIGN_CACHE_SCHEMA)
            out = {}
            for v in values:
                row = conn.execute("SELECT hits FROM benign_cache WHERE value=? AND corpus_sig=?",
                                   (v.lower(), self.signature)).fetchone()
                if row:
                    out[v] = row[0]
            return out
        finally:
            conn.close()

    def _store(self, hits: dict[str, int]):
        if not self.cache_db or not hits:
            return
        conn = sqlite3.connect(self.cache_db)
        try:
            conn.executescript(BENIGN_CACHE_SCHEMA)
            conn.executemany("INSERT OR REPLACE INTO benign_cache (value, corpus_sig, hits, "
                             "files, checked_at) VALUES (?,?,?,?,?)",
                             [(v.lower(), self.signature, n, len(self.files), time.time())
                              for v, n in hits.items()])
            conn.commit()
        finally:
            conn.close()

    def string_hits(self, values: list[str]) -> dict[str, int]:
        """{value: number of clean files containing it}. Empty without a corpus."""
        if not self.available:
            return {}
        values = [v for v in dict.fromkeys(values) if v]
        result = self._cached(values)
        todo = [v for v in values if v not in result]
        for start in range(0, len(todo), MAX_STRINGS_PER_PASS):
            batch = todo[start:start + MAX_STRINGS_PER_PASS]
            source = "\n".join(
                f'rule c{i} {{ strings: $a = "{_escape(v)}" ascii wide nocase condition: $a }}'
                for i, v in enumerate(batch))
            rules = safe_compile(source=source)
            counts = [0] * len(batch)
            for path in self.files:
                try:
                    for m in rules.match(filepath=path, timeout=SCAN_TIMEOUT):
                        counts[int(m.rule[1:])] += 1
                except yara.Error:
                    continue
            fresh = dict(zip(batch, counts))
            self._store(fresh)
            result.update(fresh)
        return result

    # ── whole-rule scan ─────────────────────────────────────────────────────
    def scan_rule(self, rule_text: str) -> dict:
        """{"available", "files_scanned", "hits": [{"file", "rules", "strings"}],
        "errors", "corpus_sig"}. hits are the false positives."""
        result = {"available": self.available, "files_scanned": 0, "hits": [], "errors": 0,
                  "corpus_sig": self.signature, "folder": self.folder}
        if not self.available:
            return result
        rules = safe_compile(source=rule_text)
        for path in self.files:
            try:
                matches = rules.match(filepath=path, timeout=SCAN_TIMEOUT)
            except yara.Error:
                result["errors"] += 1
                continue
            result["files_scanned"] += 1
            if matches:
                result["hits"].append({
                    "file": os.path.basename(path),
                    "rules": [m.rule for m in matches],
                    "strings": sorted({s.identifier for m in matches for s in m.strings}),
                })
        return result

def scan_rule(rule_text: str, folder: str, cache_db: Optional[str] = None) -> dict:
    """Convenience wrapper: scan one rule against a benign folder."""
    return BenignCorpus(folder, cache_db).scan_rule(rule_text)
