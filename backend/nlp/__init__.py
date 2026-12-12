"""SmartYARA's NLP stage: indicator extraction from a report artifact.

NLP_MODE (backend/.env):
  spacy      (default) the local spaCy pipeline (nlp/pipeline.py) MERGED with
             the regex extractor (nlp/regex_extractor.py). Regex results are
             never dropped. Runs fully offline; no report text leaves the
             machine.
  regex      the regex extractor alone (the old behaviour; for evaluation)
  spacy+gcp  as spacy, plus Google Cloud Natural Language entities, but only
             if GCP_NLP_API_KEY is set (the key goes in a header)

Every indicator: {"type", "value", "found_by": "nlp" | "regex" | "both",
"extractors": [...], "context": "malicious" | "benign" | "unclear", "cue",
"defanged"}. If spaCy or its model is missing, the regex extractor is used
with a log line; an upload never fails because of the NLP stage.
"""
import asyncio, os
from typing import Callable, Optional

from nlp import pipeline, regex_extractor

MODES = ("spacy", "regex", "spacy+gcp")
# found and shown, but not rule material (passed to the model as context only)
CONTEXT_ONLY_TYPES = ("cve", "attack_technique")

def configured_mode() -> str:
    mode = os.getenv("NLP_MODE", "spacy").strip().lower()
    return mode if mode in MODES else "spacy"

def _key(ind: dict) -> tuple:
    v = str(ind.get("value", "")).strip().rstrip(".,;:)]'\"").lower()
    return ind.get("type"), v

def merge(regex_inds: list[dict], nlp_inds: list[dict], *,
          extra_context: Optional[dict] = None, nlp_name: str = "spacy") -> list[dict]:
    """Regex results first, every one of them kept with its exact value; NLP
    results that are the same indicator mark it "both", the rest are added."""
    out, index = [], {}
    for ind in regex_inds:
        k = _key(ind)
        if k in index:
            continue
        ctx, cue = (extra_context or {}).get((ind["type"], str(ind["value"]).strip().lower()),
                                             ("unclear", None))
        entry = {"type": ind["type"], "value": ind["value"], "found_by": "regex",
                 "extractors": ["regex"], "context": ctx, "cue": cue, "defanged": False}
        index[k] = entry
        out.append(entry)
    return add(out, nlp_inds, nlp_name=nlp_name, index=index)

def add(merged: list[dict], nlp_inds: list[dict], *, nlp_name: str = "spacy",
        index: Optional[dict] = None) -> list[dict]:
    """Add NLP indicators to a merged list (in place, also returned)."""
    out = merged
    if index is None:
        index = {_key(e): e for e in merged}
    for ind in nlp_inds:
        k = _key(ind)
        name = ind.get("extractor", nlp_name)
        if k in index:
            entry = index[k]
            if name not in entry["extractors"]:
                entry["extractors"].append(name)
            entry["found_by"] = "both" if "regex" in entry["extractors"] else "nlp"
            if ind.get("context") and ind["context"] != "unclear":
                entry["context"], entry["cue"] = ind["context"], ind.get("cue")
            elif entry["context"] == "unclear" and not entry.get("cue"):
                entry["cue"] = ind.get("cue")       # e.g. "contacts (activity only)"
            entry["defanged"] = entry["defanged"] or bool(ind.get("defanged"))
            continue
        entry = {"type": ind["type"], "value": ind["value"], "found_by": "nlp",
                 "extractors": [name], "context": ind.get("context") or "unclear",
                 "cue": ind.get("cue"), "defanged": bool(ind.get("defanged"))}
        index[k] = entry
        out.append(entry)
    return out

def _regex_only(text: str) -> list[dict]:
    return [dict(i, found_by="regex", extractors=["regex"], context="unclear", cue=None,
                 defanged=False) for i in regex_extractor.extract(text)]

def extract_sync(text: str, mode: Optional[str] = None, log: Callable = print) -> dict:
    """The local part (no network): {"indicators", "entities", "mode",
    "fallback" (why spaCy wasn't used, or None), "truncated"}."""
    mode = mode or configured_mode()
    text = text or ""
    empty = {"families": [], "actors": [], "organisations": [], "products": []}
    if mode == "regex":
        return {"indicators": _regex_only(text), "entities": empty, "mode": "regex",
                "fallback": None, "truncated": False}
    regex_inds = regex_extractor.extract(text)
    try:
        result = pipeline.analyse(text, extra=regex_inds)
    except pipeline.ModelMissing as e:
        log(f"[nlp] spaCy unavailable, using the regex extractor: {e}")
        return {"indicators": _regex_only(text), "entities": empty, "mode": "regex",
                "fallback": str(e), "truncated": False}
    except Exception as e:      # never fail an upload because of NLP
        log(f"[nlp] spaCy pipeline failed ({type(e).__name__}: {e}); using the regex extractor")
        return {"indicators": _regex_only(text), "entities": empty, "mode": "regex",
                "fallback": f"{type(e).__name__}", "truncated": False}
    if result["truncated"]:
        log(f"[nlp] text longer than {pipeline.MAX_CHARS} characters: spaCy read the first "
            f"{pipeline.MAX_CHARS}, the regex extractor all of it")
    return {"indicators": merge(regex_inds, result["indicators"],
                                extra_context=result["extra_context"]),
            "entities": result["entities"], "mode": mode, "fallback": None,
            "truncated": result["truncated"]}

def spacy_only(text: str) -> list[dict]:
    """The NLP part alone (for the evaluation): the spaCy pipeline's indicators."""
    return [dict(i, found_by="nlp", extractors=["spacy"]) for i in
            pipeline.analyse(text or "")["indicators"]]

async def extract(text: str, *, mode: Optional[str] = None, gcp_key: str = "",
                  log: Callable = print) -> dict:
    """extract_sync() in a worker thread; with NLP_MODE=spacy+gcp and a key,
    Google's entities are merged in as well."""
    mode = mode or configured_mode()
    result = await asyncio.to_thread(extract_sync, text, mode, log)
    if mode == "spacy+gcp" and gcp_key and result["fallback"] is None:
        from nlp import gcp
        known = {f.lower() for f in pipeline._gazetteer().get("families", {})}
        g = await gcp.analyze(text or "", gcp_key, known)
        if g["error"]:
            log(f"[nlp] Google Cloud NLP skipped: {g['error']}")
        add(result["indicators"], [dict(i, extractor="gcp") for i in g["indicators"]])
        names = {f["name"].lower() for f in result["entities"]["families"]}
        for f in g["families"]:
            if f.lower() not in names:
                result["entities"]["families"].append({"name": f, "count": 1, "source": "gcp"})
    return result

def for_generation(indicators: list[dict]) -> list[dict]:
    """The indicators handed to rule generation (context-only types left out)."""
    return [i for i in indicators if i.get("type") not in CONTEXT_ONLY_TYPES]
