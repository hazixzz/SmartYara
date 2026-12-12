"""The local spaCy pipeline (no API key, no network after installation).

  en_core_web_sm (tok2vec, senter, ner; parser/tagger/lemmatizer excluded)
   + "smartyara_iocs"  regex IOC spans (nlp/patterns.py: defang-aware IPs,
                       domains, URLs, onions, e-mails, hashes, GUIDs, CVE IDs,
                       ATT&CK IDs, paths, registry keys, mutexes, file names,
                       commands), set as entities BEFORE ner so the statistical
                       model can't relabel them (it labels hashes CARDINAL)
   + "security_ruler"  an EntityRuler: Windows API names (token regex) and a
                       gazetteer of malware families and threat actors
                       (nlp/data/gazetteer.json, from ATT&CK + the RAG KB)
   + ner               organisations and products, filtered

Each indicator gets a context label (nlp/context.py) from its sentence.
Plain-word family names ("Chaos", "Cuba") count only with a malware word in
the same sentence ("Chaos ransomware").
"""
import json, os, re, threading
from typing import Optional

from nlp import context as ctx
from nlp.patterns import API_TOKEN_RE, find_iocs

MODEL = os.getenv("NLP_SPACY_MODEL", "en_core_web_sm")
MAX_CHARS = int(os.getenv("NLP_MAX_CHARS", "200000"))
GAZETTEER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "gazetteer.json")
_FAMILY_CONTEXT = re.compile(
    r"\b(?:ransomware|malware|rat|trojan|stealer|infostealer|loader|backdoor|botnet|worm|"
    r"family|variant|strain|sample|campaign|dropper|implant|spyware|keylogger|miner|wiper|"
    r"rootkit|group|actor|apt|gang|operators?|affiliates?)\b", re.I)
_ENTITY_STOP = {"gui", "pe", "kb", "html", "cpu", "dll", "exe", "api", "url", "ip", "dns", "http",
                "https", "tcp", "udp", "sha256", "md5", "sha1", "c2", "ioc", "iocs", "os", "id",
                "ram", "tls", "ssl", "smb", "rdp", "vm", "json", "xml", "utf-8", "ascii"}

class ModelMissing(RuntimeError):
    """spaCy or its English model is not installed."""

_lock = threading.Lock()
_state: dict = {"nlp": None, "error": None, "plain": set()}

def _gazetteer() -> dict:
    try:
        with open(GAZETTEER_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"families": {}, "actors": {}}

def _plain_word(name: str) -> bool:
    """A single ordinary Capitalised word ("Chaos"): could be English."""
    return bool(re.fullmatch(r"[A-Z][a-z]+", name))

def _register_component():
    from spacy.language import Language
    from spacy.util import filter_spans

    if "smartyara_iocs" in Language.factories:
        return

    @Language.component("smartyara_iocs")
    def ioc_component(doc):
        iocs = find_iocs(doc.text)
        doc.user_data["iocs"] = iocs
        spans = [doc.char_span(i["start"], i["end"], label="IOC", alignment_mode="expand")
                 for i in iocs if not i.get("derived")]
        doc.set_ents(filter_spans([s for s in spans if s is not None]), default="unmodified")
        return doc

def load():
    """The pipeline (loaded once). ModelMissing if spaCy or the model is missing."""
    with _lock:
        if _state["nlp"] is not None:
            return _state["nlp"]
        if _state["error"]:
            raise ModelMissing(_state["error"])
        try:
            import spacy
        except ImportError:
            _state["error"] = "spaCy is not installed (pip install -r requirements.txt)"
            raise ModelMissing(_state["error"])
        try:
            nlp = spacy.load(MODEL, exclude=["parser", "lemmatizer", "tagger", "attribute_ruler"])
        except (OSError, ImportError):
            _state["error"] = (f"the spaCy model {MODEL} is not installed "
                               f"(run: python -m spacy download {MODEL})")
            raise ModelMissing(_state["error"])
        if "senter" in nlp.disabled:
            nlp.enable_pipe("senter")
        # API traces write calls as OpenProcess(PROCESS_ALL_ACCESS): split "(" after a name
        from spacy.util import compile_infix_regex
        nlp.tokenizer.infix_finditer = compile_infix_regex(
            list(nlp.Defaults.infixes) + [r"(?<=[A-Za-z0-9])\((?=[A-Za-z_\"'])"]).finditer
        _register_component()
        nlp.add_pipe("smartyara_iocs", before="ner")
        ruler = nlp.add_pipe("entity_ruler", name="security_ruler", after="smartyara_iocs",
                             config={"overwrite_ents": False})
        patterns = [{"label": "API", "pattern": [{"TEXT": {"REGEX": API_TOKEN_RE}}]}]
        gaz = _gazetteer()
        plain = set()
        for label, names in (("MALWARE", gaz.get("families", {})), ("ACTOR", gaz.get("actors", {}))):
            for name in names:
                toks = [t.text for t in nlp.make_doc(name)]
                if _plain_word(name):
                    plain.add(name.lower())
                    pattern = [{"ORTH": t} for t in toks]          # "Chaos", not "chaos"
                else:
                    pattern = [{"LOWER": t.lower()} for t in toks]  # LockBit / lockbit
                patterns.append({"label": label, "pattern": pattern, "id": name})
        ruler.add_patterns(patterns)
        _state.update(nlp=nlp, plain=plain)
        return nlp

def _norm(value: str) -> str:
    return value.strip().lower()

def analyse(text: str, extra: Optional[list[dict]] = None) -> dict:
    """{"indicators": [{type, value, defanged, context, cue, count}],
        "entities": {families, actors, organisations, products},
        "extra_context": {(type, norm value): (context, cue)} for `extra`
        (indicators from other extractors, labelled the same way),
        "truncated": bool}. ModelMissing if the model is not installed."""
    nlp = load()
    truncated = len(text) > MAX_CHARS
    text = text[:MAX_CHARS]
    doc = nlp(text)
    iocs = list(doc.user_data.get("iocs", []))
    for ent in doc.ents:
        if ent.label_ == "API":
            iocs.append({"type": "api_import", "value": ent.text, "start": ent.start_char,
                         "end": ent.end_char, "defanged": False})
    ioc_spans = [(i["start"], i["end"]) for i in iocs]
    low_text = text.lower()

    def occurrence_label(start: int, end: int) -> tuple[str, Optional[str]]:
        span = doc.char_span(start, end, alignment_mode="expand")
        if span is None or not len(span):
            return "unclear", None
        sent = span[0].sent
        unit = ctx.unit_bounds(text, start, end, sent.start_char, sent.end_char)
        return ctx.label_occurrence(text, start, end, unit, ioc_spans)

    groups: dict = {}
    for i in sorted(iocs, key=lambda x: x["start"]):
        key = (i["type"], _norm(i["value"]))
        g = groups.setdefault(key, {"type": i["type"], "value": i["value"],
                                    "defanged": False, "pairs": []})
        g["defanged"] = g["defanged"] or i["defanged"]
        g["pairs"].append(occurrence_label(i["start"], i["end"]))
    indicators = []
    for g in groups.values():
        context = ctx.combine([label for label, _ in g["pairs"]])
        cue = next((c for label, c in g["pairs"] if label == context and c), None)
        indicators.append({"type": g["type"], "value": g["value"], "defanged": g["defanged"],
                           "context": context, "cue": cue, "count": len(g["pairs"])})

    # indicators found by other extractors: label every occurrence of the value
    extra_context = {}
    for ind in extra or []:
        value = str(ind.get("value", ""))
        key = (ind.get("type"), _norm(value))
        if not value or key in extra_context:
            continue
        labels, cues, pos = [], [], 0
        needle = value.lower()
        while True:
            at = low_text.find(needle, pos)
            if at == -1:
                break
            label, cue = occurrence_label(at, at + len(value))
            labels.append(label)
            if cue and label != "unclear":
                cues.append((label, cue))
            pos = at + len(value)
        context = ctx.combine(labels) if labels else "unclear"
        extra_context[key] = (context, next((c for l, c in cues if l == context), None))

    return {"indicators": indicators, "entities": _entities(doc, ioc_spans),
            "extra_context": extra_context, "truncated": truncated}

def _entities(doc, ioc_spans) -> dict:
    gaz = _gazetteer()
    families, actors, orgs, products = {}, {}, {}, {}
    plain = _state["plain"]
    known = {n.lower() for n in gaz.get("families", {})} | {n.lower() for n in gaz.get("actors", {})}
    for ent in doc.ents:
        if ent.label_ in ("MALWARE", "ACTOR"):
            name = ent.ent_id_ or ent.text
            if name.lower() in plain and not _FAMILY_CONTEXT.search(ent.sent.text):
                continue
            bucket = families if ent.label_ == "MALWARE" else actors
            source = gaz.get("families" if ent.label_ == "MALWARE" else "actors", {}).get(name)
            entry = bucket.setdefault(name.lower(), {"name": name, "count": 0, "source": source})
            entry["count"] += 1
        elif ent.label_ in ("ORG", "PRODUCT"):
            t = " ".join(ent.text.split())
            if ("\n" in ent.text or not 3 <= len(t) <= 40 or not re.search(r"[A-Za-z]{2}", t)
                    or re.search(r"[\\/:{}@=<>|]", t) or t.lower() in _ENTITY_STOP
                    or t.lower() in known
                    or any(s < ent.end_char and ent.start_char < e for s, e in ioc_spans)):
                continue
            bucket = orgs if ent.label_ == "ORG" else products
            entry = bucket.setdefault(t.lower(), {"name": t, "count": 0})
            entry["count"] += 1
    def top(d):
        return sorted(d.values(), key=lambda x: (-x["count"], x["name"].lower()))[:15]
    return {"families": top(families), "actors": top(actors), "organisations": top(orgs),
            "products": top(products)}

def reset_for_tests(error: Optional[str] = None):
    """Forget the loaded pipeline; with `error`, behave as if the model were missing."""
    with _lock:
        _state.update(nlp=None, error=error, plain=set())
