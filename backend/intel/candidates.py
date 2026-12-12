"""Candidate rule strings found in an artifact, independent of the model.

The model picks a few strings; extract_candidates() lists everything usable
in the artifact (extracted indicators plus file names, onion hosts, GUIDs,
mutexes, unusual file extensions, quoted ransom-note phrases and commands),
each cleaned and classified. The rule builder uses the pool to

- report what was extracted, kept and dropped, with the reason, and
- top up a rule whose model strings are too few or too weak, so strong and
  medium evidence in the artifact is not lost.

Nothing here is specific to a malware family: only patterns.
"""
import re

from intel.classify import (FILE_EXTENSIONS, classify_string, shorten_user_path,
                            trim_sentence_punct)

# kinds whose text may really end in punctuation (a note sentence, a command)
KEEP_PUNCTUATION = ("ransom_note_text", "command_line", "generic_text")

_ONION = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)
_HASH = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
_GUID = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                   r"[0-9A-Fa-f]{12}\}")
# not "AppData\Local\Temp": a mutex name stands on its own
_MUTEX = re.compile(r"(?<![\\\w])(?:Global|Local)\\[\w.{}-]{4,80}")
_PROSE = re.compile(r"^(?:[-*•]|\[|\d+[.)]\s)")
_FILE = re.compile(r"(?<![\w\\/.-])([\w][\w.-]{1,80}\.([A-Za-z0-9]{2,6}))(?![\w-])")
# an extension registered for encrypted files: HKCR / Classes\.ext
_CLASS_EXT = re.compile(r"Classes\\(\.[A-Za-z0-9_-]{3,15})\b", re.I)
# "extension .xyz", "renamed to *.xyz", "x.docx -> x.docx.xyz"
_STATED_EXT = re.compile(r"(?:extension\s+|renamed? to\s+\*?)(\.[A-Za-z0-9_-]{3,15})\b|"
                         r"\.\w{2,5} -> \S+?(\.[A-Za-z0-9_-]{3,15})\b", re.I)
_QUOTED = re.compile(r"\"([^\"\r\n]{20,200})\"")
# a registry path as extracted, cut at "(default)" or at the space in
# "Control Panel": keep only keys with 3+ parts
_REG_DEFAULT = re.compile(r"\\\(default\)?$", re.I)

def _clean(value: str, kind: str) -> tuple[str | None, str | None]:
    """(cleaned value or None, note)."""
    v = value.strip().strip('"')
    if kind == "registry_key":
        v = _REG_DEFAULT.sub("", v)
        if v.count("\\") < 2:
            return None, "registry key cut short by the extractor"
    if kind == "file_path":
        if v.count("\\") < 2 and v.count("/") < 2:
            return None, "path cut short by the extractor"
        short = shorten_user_path(v)
        if short:
            return short, "user-profile path shortened to the file name"
    if kind == "url" and _ONION.search(v):
        return _ONION.search(v).group(0), "onion URL reduced to its host"
    return v, None

def extract_candidates(artifact_text: str, indicators: list[dict]) -> list[dict]:
    """[{"value", "kind", "source", "note", "context"}], de-duplicated
    (case-insensitive), in the order found. source: "indicator" or
    "artifact"; context: the NLP stage's label for an indicator
    (malicious / benign / unclear), None for artifact matches."""
    text = artifact_text or ""
    raw: list[tuple[str, str]] = []
    contexts = {}
    # the NLP stage's values first: when the same indicator is also matched
    # below (with a trailing period, say), the NLP value is the one kept
    nlp_first = sorted(indicators or [], key=lambda i: i.get("found_by") not in ("nlp", "both"))
    for ind in nlp_first:
        value = str(ind.get("value", ""))
        raw.append((value, "indicator"))
        if ind.get("context"):
            for v in (value, trim_sentence_punct(value.strip())):
                contexts.setdefault(v.strip().strip('"').lower(), ind["context"])
    # hashes: never rule strings, but threat intel can tie them to a family
    raw += [(m.group(0), "artifact") for m in _HASH.finditer(text)]
    raw += [(m.group(0), "artifact") for m in _ONION.finditer(text)]
    raw += [(m.group(0), "artifact") for m in _GUID.finditer(text)]
    raw += [(m.group(0), "artifact") for m in _MUTEX.finditer(text)]
    for m in _FILE.finditer(text):
        if m.group(2).lower() in FILE_EXTENSIONS and not re.fullmatch(r"[\d.]+", m.group(1)):
            raw.append((m.group(1), "artifact"))
    raw += [(m.group(1), "artifact") for m in _CLASS_EXT.finditer(text)]
    raw += [(m.group(1) or m.group(2), "artifact") for m in _STATED_EXT.finditer(text)]
    for m in _QUOTED.finditer(text):
        if classify_string(m.group(1)) == "ransom_note_text":
            raw.append((m.group(1), "artifact"))
    # command lines (always weak, listed so the report says why they're not used)
    for line in text.splitlines():
        line = line.strip().strip('"')
        if 8 <= len(line) <= 200 and not _PROSE.match(line) \
                and classify_string(line) == "command_line":
            raw.append((line, "artifact"))

    out, seen = [], set()
    for value, source in raw:
        if not value:
            continue
        # "creates the mutex Global\X_1." -> Global\X_1: sentence punctuation
        # is never part of a mutex, file, GUID, path or network indicator
        trimmed = trim_sentence_punct(value.strip())
        if trimmed and classify_string(trimmed) not in KEEP_PUNCTUATION:
            value = trimmed
        kind = classify_string(value)
        cleaned, note = _clean(value, kind)
        if cleaned is None:
            if value.lower() not in seen:
                seen.add(value.lower())
                out.append({"value": value, "kind": kind, "source": source, "note": note,
                            "unusable": True})
            continue
        kind = classify_string(cleaned)
        key = cleaned.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"value": cleaned, "kind": kind, "source": source, "note": note,
                    "context": contexts.get(value.strip().strip('"').lower())})
    return out
