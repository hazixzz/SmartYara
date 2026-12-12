"""Builds YARA rules from the structured JSON an LLM returns, and analyses rules.

The LLM never writes YARA text directly (when STRUCTURED_OUTPUT is on). It
returns JSON matching RULE_SCHEMA, and build_rule():
  - keeps only strings whose value really appears in the artifact or its
    extracted indicators (anti-hallucination),
  - escapes text strings and validates hex/regex strings,
  - enforces a strong condition: at least 2 strings must match when there
    are 2 or more, no `true`, and a file-type check only in an AND.
analyze_condition() works out the smallest number of strings that can fire a
condition; analyze_rule_text() gives the same metrics for any rule text
(used by the evaluation script for raw and template rules too).
"""
import itertools, json, math, os, re
from datetime import datetime
from typing import Optional

from intel.classify import (NOCASE_KINDS, brittle_reason, classify_string, context_kind,
                            is_note_string, shorten_user_path, tier_for)
from intel.confidence import calibrate
from intel.filetype import detect_target_type, guard_for

ALLOWED_MODIFIERS = ("ascii", "wide", "nocase", "fullword")
THREAT_LEVELS = ("low", "medium", "high")
MAX_STRINGS = 20
MAX_STRING_LENGTH = 300
MAX_TAGS = 10
MAX_RULE_NAME = 64
# With this many strings or more, a condition may not demand nearly all of
# them: "all of 7" misses small variants, so it is relaxed to
# max(2, ceil(CONDITION_MAX_REQUIRED_RATIO * count)) of them
RELAX_MIN_STRINGS = 5
RELAX_TRIGGER_RATIO = 0.8
CONDITION_MAX_REQUIRED_RATIO = float(os.getenv("CONDITION_MAX_REQUIRED_RATIO", "0.6"))

# Names a model gives when it has nothing specific to say (compared without
# underscores and digits)
GENERIC_RULE_NAMES = {
    "rule", "yararule", "malware", "malwarerule", "malwareartifact", "artifact",
    "artifactrule", "detection", "detect", "detectmalware", "malwaredetection",
    "generic", "genericmalware", "sample", "test", "testrule", "malicious",
    "maliciousartifact", "suspicious", "unknown", "unknownmalware", "smartyararule",
}
# Short behaviour words for rule names, by ATT&CK technique (most telling first)
BEHAVIOUR_NAMES = [
    ("T1486", "Ransomware"), ("T1490", "ShadowDelete"), ("T1055", "ProcessInjection"),
    ("T1056.001", "Keylogger"), ("T1003.001", "CredDump"), ("T1115", "ClipboardSteal"),
    ("T1113", "ScreenCapture"), ("T1105", "Downloader"), ("T1071.001", "WebC2"),
    ("T1547.001", "RunKey"), ("T1053.005", "SchedTask"), ("T1543.003", "Service"),
    ("T1059.001", "PowerShell"), ("T1622", "AntiDebug"), ("T1134", "TokenManip"),
    ("T1112", "Registry"),
]

RULE_SCHEMA = {
    "type": "object",
    "properties": {
        "rule_name": {"type": "string"},
        "description": {"type": "string"},
        "threat_level": {"type": "string", "enum": list(THREAT_LEVELS)},
        "tags": {"type": "array", "items": {"type": "string"}},
        "strings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "kind": {"type": "string", "enum": ["text", "hex", "regex"]},
                    "value": {"type": "string"},
                    "modifiers": {"type": "array",
                                  "items": {"type": "string", "enum": list(ALLOWED_MODIFIERS)}},
                    "source_indicator": {"type": "string"},
                },
                "required": ["id", "kind", "value"],
            },
        },
        "condition": {
            "type": "object",
            "properties": {
                "type": {"type": "string", "enum": ["n_of", "expression"]},
                "n": {"type": "integer"},
                "expression": {"type": "string"},
            },
            "required": ["type"],
        },
        "rationale": {"type": "string"},
        # optional: the malware family the artifact belongs to, e.g. "LockBit 2.0"
        "target_family": {"type": "string"},
    },
    "required": ["rule_name", "description", "threat_level", "strings", "condition",
                 "rationale"],
}

def gemini_schema(schema: dict = RULE_SCHEMA) -> dict:
    """Gemini's responseSchema uses upper-case type names (OBJECT, STRING, ...)."""
    out = {}
    for key, value in schema.items():
        if key == "type":
            out[key] = value.upper()
        elif key == "properties":
            out[key] = {name: gemini_schema(sub) for name, sub in value.items()}
        elif key == "items":
            out[key] = gemini_schema(value)
        else:
            out[key] = value
    return out

class BuildError(ValueError):
    """The structured output can't be turned into an acceptable rule."""

# ── Grounding: does a string really come from this artifact? ─────────────────
def _haystack(indicators: list[dict], artifact_text: str) -> str:
    return "\n".join([artifact_text or ""] + [str(i.get("value", "")) for i in indicators])

def _ground_text(value: str, hay_lower: str, hay: Optional[str] = None) -> Optional[str]:
    """The form of `value` found in the artifact, or None. Models sometimes
    double the backslashes in paths, so that variant is tried too. With the
    original text (`hay`), the artifact's own spelling (case) is returned."""
    for candidate in (value, value.replace("\\\\", "\\")):
        if candidate and candidate.lower() in hay_lower:
            if candidate in (hay or ""):
                return candidate
            if hay is not None and len(hay) == len(hay_lower):
                i = hay_lower.find(candidate.lower())
                return hay[i:i + len(candidate)]
            return candidate
    return None

_HEX_TOKEN = re.compile(r"[0-9A-Fa-f?]{2}|~[0-9A-Fa-f?]{2}|\[[0-9\-\s]*\]|[()|]")

def _normalise_hex(value: str) -> Optional[str]:
    """Hex string body without braces, or None if it isn't valid hex syntax."""
    body = value.strip()
    if body.startswith("{") and body.endswith("}"):
        body = body[1:-1]
    compact = re.sub(r"\s+", "", body)
    tokens = _HEX_TOKEN.findall(compact)
    if not tokens or "".join(tokens) != compact.replace(" ", ""):
        return None
    if sum(1 for t in tokens if re.fullmatch(r"[0-9A-Fa-f]{2}", t)) < 2:
        return None
    return " ".join(tokens)

def _hex_grounded(hex_body: str, data: bytes) -> bool:
    """The longest run of fixed bytes (outside alternations) must appear."""
    runs, current, depth = [], [], 0
    for tok in hex_body.split():
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
        if depth == 0 and re.fullmatch(r"[0-9A-Fa-f]{2}", tok):
            current.append(int(tok, 16))
        else:
            if current:
                runs.append(bytes(current))
            current = []
    if current:
        runs.append(bytes(current))
    longest = max(runs, key=len, default=b"")
    return len(longest) >= 2 and longest in data

def _split_regex(value: str) -> tuple[str, bool]:
    """Strip /.../flags if the model included them; returns (pattern, nocase)."""
    m = re.fullmatch(r"/(.*)/([is]*)", value.strip(), re.S)
    if m:
        return m.group(1), "i" in m.group(2)
    return value, False

def _regex_grounded(pattern: str, nocase: bool, text: str) -> bool:
    try:
        return re.search(pattern, text, re.I if nocase else 0) is not None
    except re.error:
        return False

def escape_yara_text(s: str) -> str:
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
    return "".join(out)

def _identifier(value: str, fallback: str, max_len: int = 128) -> str:
    ident = re.sub(r"[^A-Za-z0-9_]", "_", value or "").strip("_")
    if not ident:
        ident = fallback
    if not ident:
        return ""   # e.g. a tag made only of punctuation
    if ident[0].isdigit():
        ident = "_" + ident
    if ident.lower() in YARA_KEYWORDS:
        ident += "_rule"
    return ident[:max_len]

YARA_KEYWORDS = {
    "all", "and", "any", "ascii", "at", "base64", "base64wide", "condition", "contains",
    "endswith", "entrypoint", "false", "filesize", "for", "fullword", "global", "import",
    "icontains", "iendswith", "iequals", "in", "include", "int16", "int16be", "int32",
    "int32be", "int8", "int8be", "istartswith", "matches", "meta", "nocase", "none", "not",
    "of", "or", "private", "rule", "startswith", "strings", "them", "true", "uint16",
    "uint16be", "uint32", "uint32be", "uint8", "uint8be", "wide", "xor", "defined",
}

# ── Condition analysis ───────────────────────────────────────────────────────
class ConditionError(ValueError):
    """The condition uses syntax this checker can't analyse."""

_COND_TOKEN = re.compile(r"""
    \s*(?:
      (?P<str>[$#@!][A-Za-z0-9_]*\*?)
    | (?P<num>0x[0-9A-Fa-f]+|\d+(?:KB|MB)?)
    | (?P<word>[A-Za-z_][A-Za-z0-9_.]*)
    | (?P<lit>"(?:\\.|[^"\\])*")
    | (?P<op>==|!=|<=|>=|<<|>>|\.\.|[<>()\[\],%+\-*\\&|^~])
    )""", re.X)

FILETYPE_PREFIXES = ("uint8", "uint16", "uint32", "int8", "int16", "int32",
                     "pe.", "elf.", "dotnet.", "macho.", "magic.")

def _tokenize(cond: str) -> list[tuple[str, str]]:
    tokens, pos = [], 0
    cond = cond.strip()
    while pos < len(cond):
        m = _COND_TOKEN.match(cond, pos)
        if not m or m.end() == pos:
            if cond[pos:].strip() == "":
                break
            raise ConditionError(f"can't read the condition near: {cond[pos:pos + 20]!r}")
        kind = m.lastgroup
        tokens.append((kind, m.group(kind)))
        pos = m.end()
    return tokens

class _Parser:
    """Recursive-descent parser for the common subset of YARA conditions.
    Produces nodes: ("or", [..]), ("and", [..]), ("not", n), ("str", id),
    ("quant", how, n, ids), ("pred", kind, refs, raw)."""

    def __init__(self, cond: str):
        self.tokens = _tokenize(cond)
        self.i = 0

    def peek(self, offset=0):
        j = self.i + offset
        return self.tokens[j] if j < len(self.tokens) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def expect(self, value):
        kind, val = self.take()
        if val != value:
            raise ConditionError(f"expected {value!r}, found {val!r}")

    def parse(self):
        node = self.parse_or()
        if self.i != len(self.tokens):
            raise ConditionError(f"unexpected {self.peek()[1]!r}")
        return node

    def parse_or(self):
        parts = [self.parse_and()]
        while self.peek() == ("word", "or"):
            self.take()
            parts.append(self.parse_and())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def parse_and(self):
        parts = [self.parse_not()]
        while self.peek() == ("word", "and"):
            self.take()
            parts.append(self.parse_not())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def parse_not(self):
        if self.peek() == ("word", "not"):
            self.take()
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_set(self):
        if self.peek() == ("word", "them"):
            self.take()
            return ["*"]
        self.expect("(")
        ids = []
        while True:
            kind, val = self.take()
            if kind != "str" or not val.startswith("$") or len(val) < 2:
                raise ConditionError(f"expected a string id in a set, found {val!r}")
            ids.append(val[1:])
            if self.peek()[1] == ",":
                self.take()
                continue
            self.expect(")")
            return ids

    def parse_atom(self):
        kind, val = self.peek()
        if val == "(":
            # a parenthesised sub-expression, unless it's part of a comparison
            self.take()
            node = self.parse_or()
            self.expect(")")
            return node
        if kind == "word" and val in ("true", "false"):
            self.take()
            return ("pred", val, [], val)
        if kind == "word" and val == "for":
            raise ConditionError("'for' loops are not supported")
        # quantifiers: N of / N% of / any of / all of / none of
        if (kind == "num" or (kind == "word" and val in ("any", "all", "none"))):
            nxt = self.peek(1)
            pct = nxt[1] == "%"
            if nxt == ("word", "of") or (pct and self.peek(2) == ("word", "of")):
                self.take()
                if pct:
                    self.take()
                self.take()   # "of"
                ids = self.parse_set()
                how = val if kind == "word" else ("pct" if pct else "n")
                n = int(val, 0) if kind == "num" and not val.endswith(("KB", "MB")) else None
                return ("quant", how, n, ids)
        if kind == "str" and val.startswith("$"):
            if len(val) < 2 or val.endswith("*"):
                raise ConditionError(f"{val!r} can't be used on its own here")
            self.take()
            # "$a at 100" / "$a in (0..100)": still needs $a to match
            if self.peek() == ("word", "at"):
                self.take()
                self.take()
            elif self.peek() == ("word", "in"):
                self.take()
                self._skip_balanced()
            return ("str", val[1:])
        return self.parse_predicate()

    def _skip_balanced(self):
        self.expect("(")
        depth = 1
        while depth:
            kind, val = self.take()
            if val is None:
                raise ConditionError("unbalanced parentheses")
            depth += {"(": 1, ")": -1}.get(val, 0)

    def parse_predicate(self):
        """A comparison or function call (filesize, uint16(0) == .., #a > 2,
        pe.is_pe ...): taken up to the next and/or/closing bracket."""
        start, depth, refs, raw = self.i, 0, [], []
        while True:
            kind, val = self.peek()
            if val is None:
                break
            if depth == 0 and (val == ")" or (kind == "word" and val in ("and", "or"))):
                break
            if val == "(":
                depth += 1
            elif val == ")":
                depth -= 1
            if kind == "str":
                if val[0] == "$":
                    raise ConditionError(f"can't analyse {val!r} inside a comparison")
                refs.append(val[1:])
            if kind == "word" and val in ("of", "for"):
                raise ConditionError(f"can't analyse {val!r} here")
            raw.append(val)
            self.take()
        if self.i == start:
            raise ConditionError(f"unexpected {self.peek()[1]!r}")
        text = " ".join(raw)
        is_filetype = any(v.startswith(FILETYPE_PREFIXES) for v in raw)
        return ("pred", "filetype" if is_filetype and not refs else "other", refs, text)

def _expand(ids: list[str], defined: list[str]) -> list[str]:
    out = []
    for i in ids:
        if i == "*":
            out.extend(defined)
        elif i.endswith("*"):
            out.extend(d for d in defined if d.startswith(i[:-1]))
        else:
            out.append(i)
    return out

def _evaluate(node, matched: set, defined: list[str]) -> bool:
    """True if the condition holds when exactly `matched` strings match and
    every non-string check (file type, filesize, ...) is assumed true."""
    op = node[0]
    if op == "or":
        return any(_evaluate(n, matched, defined) for n in node[1])
    if op == "and":
        return all(_evaluate(n, matched, defined) for n in node[1])
    if op == "not":
        return not _evaluate(node[1], matched, defined)
    if op == "str":
        return node[1] in matched
    if op == "quant":
        _, how, n, ids = node
        ids = _expand(ids, defined)
        count = sum(1 for i in ids if i in matched)
        if how == "any":
            return count >= 1
        if how == "all":
            return count == len(ids)
        if how == "none":
            return count == 0
        if how == "pct":
            return count >= math.ceil(len(ids) * n / 100)
        return count >= n
    _, kind, refs, _ = node
    if kind == "false":
        return False
    return all(r in matched for r in refs)

def _walk(node):
    yield node
    if node[0] in ("or", "and"):
        for n in node[1]:
            yield from _walk(n)
    elif node[0] == "not":
        yield from _walk(node[1])

MAX_CONDITION_EVALUATIONS = 50_000   # caps the subset search on big rules

def analyze_condition(condition: str, string_ids: list[str]) -> dict:
    """n_required: the fewest strings that can make the condition true (with
    every non-string check assumed true). Exact unless the rule is so big that
    the search budget runs out; then n_required is a lower bound and
    n_required_exact is False. Never raises: problems are in "error"."""
    result = {"parsed": False, "n_required": None, "n_required_exact": True,
              "undefined": [], "has_true": False, "filetype_checks": [], "error": None}
    try:
        tree = _Parser(condition).parse()
    except ConditionError as e:
        result["error"] = str(e)
        return result
    result["parsed"] = True
    referenced = []
    for node in _walk(tree):
        if node[0] == "str":
            referenced.append(node[1])
        elif node[0] == "quant":
            referenced.extend(i for i in node[3] if i != "*")
        elif node[0] == "pred":
            referenced.extend(node[2])
            if node[1] == "true":
                result["has_true"] = True
            if node[1] == "filetype":
                result["filetype_checks"].append(node[3])
    for ref in referenced:
        if ref.endswith("*"):
            if not any(s.startswith(ref[:-1]) for s in string_ids):
                result["undefined"].append(f"${ref}")
        elif ref not in string_ids:
            result["undefined"].append(f"${ref}")
    spent = 0
    for k in range(0, len(string_ids) + 1):
        spent += math.comb(len(string_ids), k)
        if spent > MAX_CONDITION_EVALUATIONS:
            result["n_required"], result["n_required_exact"] = k, False
            break
        if any(_evaluate(tree, set(combo), string_ids)
               for combo in itertools.combinations(string_ids, k)):
            result["n_required"] = k
            break
    else:
        result["n_required"] = len(string_ids) + 1   # can never be true
    return result

def min_required_strings(n_strings: int) -> int:
    """The policy: 2 strings must match when there are 2 or more."""
    return 2 if n_strings >= 2 else 1

def max_required_strings(n_strings: int, ratio: Optional[float] = None) -> Optional[int]:
    """The most strings a condition may demand, or None if there's no cap
    (fewer than RELAX_MIN_STRINGS strings: "all of 3" is fine)."""
    if n_strings < RELAX_MIN_STRINGS:
        return None
    ratio = CONDITION_MAX_REQUIRED_RATIO if ratio is None else ratio
    return max(2, math.ceil(ratio * n_strings))

def is_over_strict(n_required: Optional[int], n_strings: int) -> bool:
    return (n_strings >= RELAX_MIN_STRINGS and n_required is not None
            and n_required >= math.ceil(RELAX_TRIGGER_RATIO * n_strings))

# ── Rule names (set by code; the model's name is only a suggestion) ──────────
_DATE_IN_NAME = re.compile(r"(?<![0-9])(?:(?:19|20)\d{2}[-_]?\d{2}[-_]?\d{2}|(?:19|20)\d{2})(?![0-9])")

def clean_rule_name(suggested: str, artifact_text: str, filename: str,
                    technique_ids: Optional[list[str]] = None) -> tuple[str, list[str]]:
    """A valid YARA identifier (<= MAX_RULE_NAME chars) and notes on what was
    changed. Dates/years that don't appear in the artifact are removed (models
    invent them), and generic names are replaced by one built from the main
    behaviour and the filename, e.g. SmartYARA_ProcessInjection_RunKey_report."""
    notes = []
    # plain cleanup first; keywords and leading digits are handled at the end,
    # so a suggested name like "rule" is still recognised as generic
    name = re.sub(r"[^A-Za-z0-9_]", "_", suggested or "").strip("_")
    for m in reversed(list(_DATE_IN_NAME.finditer(name))):
        if m.group() not in (artifact_text or ""):
            name = name[:m.start()] + name[m.end():]
            notes.append(f"removed invented date {m.group()!r} from the rule name")
    name = re.sub(r"_{2,}", "_", name).strip("_")
    if re.sub(r"[_0-9]", "", name).lower() in GENERIC_RULE_NAMES or len(name) < 3:
        behaviours = [word for tid, word in BEHAVIOUR_NAMES if tid in (technique_ids or [])][:2]
        stem = _identifier(os.path.splitext(os.path.basename(filename or ""))[0], "artifact", 40)
        replacement = "_".join(["SmartYARA"] + behaviours + [stem])
        notes.append(f"replaced generic rule name {suggested!r} with {replacement!r}")
        name = replacement
    if name[0].isdigit():
        name = "_" + name
    if name.lower() in YARA_KEYWORDS:
        name += "_rule"
    return name[:MAX_RULE_NAME].rstrip("_"), notes

def n_of_condition(n: int, n_strings: int) -> str:
    n = max(1, min(n, n_strings))
    return "all of them" if n == n_strings else f"{n} of them"

# ── Building a rule from the structured output ───────────────────────────────
def parse_rule_json(text: str) -> dict:
    """The JSON object in a model's reply (tolerates ``` fences around it)."""
    cleaned = text.strip()
    fenced = re.search(r"```(?:json)?\s*(.*?)```", cleaned, re.S)
    if fenced:
        cleaned = fenced.group(1).strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end == -1:
        raise BuildError("the reply is not a JSON object")
    try:
        spec = json.loads(cleaned[start:end + 1])
    except json.JSONDecodeError as e:
        raise BuildError(f"invalid JSON: {e.msg} at position {e.pos}")
    if not isinstance(spec, dict):
        raise BuildError("the reply is not a JSON object")
    return spec

def build_rule(spec: dict, indicators: list[dict], artifact_text: str, *,
               fallback_name: str = "smartyara_rule", date: str = "",
               attack_techniques: Optional[list[str]] = None,
               generated_by: str = "", policy: str = "basic",
               assess=None, map_mitre=None, exclude_values=(), require_more: bool = False,
               benign_drop_ratio: float = 0.05, target_family: Optional[str] = None,
               tier_options: Optional[dict] = None) -> dict:
    """Turns the model's JSON into YARA text. Returns {"rule_text", "rule_name",
    "rationale", "notes", "n_strings", "n_dropped", "grounded_ratio",
    "condition_type", "n_required", "relaxed"}; raises BuildError if no
    acceptable rule can be made. The rule name and meta (date, author,
    generated_by, version) are set here, not taken from the model.

    policy="tiered" (what the app uses) builds the condition from string
    strength tiers and adds file-type targeting, ATT&CK evidence and an FP
    risk; see build_tiered(). "basic" is the Phase 2B behaviour, kept for
    comparison in the evaluation."""
    notes = []
    hay = _haystack(indicators, artifact_text)
    hay_lower = hay.lower()
    data = hay.encode("utf-8", "ignore")

    raw_strings = spec.get("strings") or []
    if not isinstance(raw_strings, list):
        raise BuildError("'strings' must be a list")
    kept, seen_ids, seen_values, dropped = [], set(), set(), []
    for i, s in enumerate(raw_strings[:MAX_STRINGS * 2]):
        if not isinstance(s, dict):
            continue
        kind = str(s.get("kind", "text")).lower()
        value = str(s.get("value", ""))
        if not value or len(value) > MAX_STRING_LENGTH:
            dropped.append(value[:40] or "(empty)")
            continue
        mods = [m for m in dict.fromkeys(str(m).lower() for m in (s.get("modifiers") or []))
                if m in ALLOWED_MODIFIERS]
        if kind == "hex":
            body = _normalise_hex(value)
            if not body or not _hex_grounded(body, data):
                dropped.append(value[:40])
                continue
            literal, mods = "{ " + body + " }", []   # hex strings take no modifiers
            raw_value = body
        elif kind == "regex":
            pattern, nocase = _split_regex(value)
            if nocase and "nocase" not in mods:
                mods.append("nocase")
            if "/" in pattern.replace("\\/", "") or not _regex_grounded(
                    pattern, "nocase" in mods, hay):
                dropped.append(value[:40])
                continue
            literal = f"/{pattern}/"
            raw_value = pattern
        else:
            grounded = _ground_text(value, hay_lower, hay if policy == "tiered" else None)
            if grounded is None:
                dropped.append(value[:40])
                continue
            kind, literal = "text", f'"{escape_yara_text(grounded)}"'
            raw_value = grounded
            if "\\\\" in value and "\\\\" not in grounded:
                notes.append(f"un-doubled backslashes in {value[:40]!r}")
            # the match is case-insensitive unless the exact case appears
            if grounded not in hay and "nocase" not in mods:
                mods.append("nocase")
        if (kind, literal) in seen_values:
            continue
        sid = _identifier(str(s.get("id", "")).lstrip("$"), f"s{i}", 64)
        if sid in seen_ids:
            sid = f"{sid}_{i}"
        seen_ids.add(sid)
        seen_values.add((kind, literal))
        kept.append({"id": sid, "kind": kind, "literal": literal, "modifiers": mods,
                     "value": raw_value})
        if len(kept) >= MAX_STRINGS:
            break

    total = len([s for s in raw_strings if isinstance(s, dict)])
    if dropped:
        notes.append(f"dropped {len(dropped)} string(s) not found in the artifact: "
                     + ", ".join(repr(d) for d in dropped[:5]))
    if policy == "tiered":
        return build_tiered(spec, kept, indicators, artifact_text, notes=notes,
                            n_dropped=len(dropped), total=total, fallback_name=fallback_name,
                            date=date, generated_by=generated_by, assess=assess,
                            map_mitre=map_mitre, exclude_values=exclude_values,
                            require_more=require_more, benign_drop_ratio=benign_drop_ratio,
                            target_family=target_family, ungrounded=dropped, **(tier_options or {}))
    if not kept:
        raise BuildError("none of the strings appear in the artifact "
                         "(copy string values exactly from the indicators or excerpt)")
    if len(kept) < 2:
        raise BuildError("only one usable string; a single string is too weak - give at "
                         "least 2 strings copied from the artifact")

    # condition, with the strength policy enforced
    ids = [s["id"] for s in kept]
    needed = min_required_strings(len(ids))
    cond_spec = spec.get("condition") if isinstance(spec.get("condition"), dict) else {}
    ctype = cond_spec.get("type", "n_of")
    if ctype == "expression" and str(cond_spec.get("expression", "")).strip():
        expression = str(cond_spec["expression"]).strip()
        check = analyze_condition(expression, ids)
        problem = None
        if not check["parsed"]:
            problem = f"could not check the condition ({check['error']})"
        elif check["undefined"]:
            problem = f"it uses undefined or dropped strings {', '.join(check['undefined'])}"
        elif check["n_required"] < needed:
            if check["has_true"]:
                problem = "it contains `true`, so it always matches"
            elif check["n_required"] == 0:
                problem = "it can match with no strings at all (e.g. a lone file-type check)"
            else:
                problem = f"it can match with only {check['n_required']} string"
        if problem:
            n = max(needed, int(cond_spec.get("n") or 0))
            condition = n_of_condition(n, len(ids))
            filetype = check["filetype_checks"][:1] if check["parsed"] else []
            if filetype:
                condition = f"{filetype[0]} and {condition}"
            notes.append(f"condition {expression!r} replaced with {condition!r}: {problem}")
        else:
            condition = expression
    else:
        try:
            n = int(cond_spec.get("n") or needed)
        except (TypeError, ValueError):
            n = needed
        if n < needed:
            notes.append(f"raised n from {n} to {needed} (at least {needed} strings must match)")
        condition = n_of_condition(max(n, needed), len(ids))

    # too strict: demanding (nearly) every string misses small variants
    rationale_extra = None
    check = analyze_condition(condition, ids)
    if is_over_strict(check["n_required"], len(ids)):
        cap = max_required_strings(len(ids))
        before = ("all" if check["n_required"] >= len(ids) else str(check["n_required"]))
        relaxed = n_of_condition(cap, len(ids))
        if check["filetype_checks"]:
            relaxed = f"{check['filetype_checks'][0]} and {relaxed}"
        notes.append(f"condition {condition!r} relaxed to {relaxed!r} "
                     f"(needed {before} of {len(ids)} strings)")
        rationale_extra = (f"Condition relaxed from {before} of {len(ids)} to {cap} of "
                           f"{len(ids)} so small variants still match.")
        condition = relaxed

    final = analyze_condition(condition, ids)

    techniques = list(attack_techniques or [])
    name, name_notes = clean_rule_name(str(spec.get("rule_name", "")), artifact_text,
                                       fallback_name, techniques)
    notes += name_notes
    level = str(spec.get("threat_level", "medium")).lower()
    if level not in THREAT_LEVELS:
        level = "medium"
    tags = []
    for t in list(spec.get("tags") or []) + [t.replace(".", "_") for t in techniques]:
        tag = _identifier(str(t), "", 40)
        if tag and tag not in tags:
            tags.append(tag)
    tags = tags[:MAX_TAGS]

    # meta comes from code; only the description is the model's (escaped)
    meta = [("description", str(spec.get("description", "")).strip() or "Generated by SmartYARA"),
            ("author", "SmartYARA"),
            ("date", date or datetime.now().strftime("%Y-%m-%d")),
            ("generated_by", generated_by), ("threat_level", level)]
    if techniques:
        meta.append(("mitre_attack", ", ".join(techniques)))
    lines = [f"rule {name}{' : ' + ' '.join(tags) if tags else ''} {{", "    meta:"]
    lines += [f'        {k} = "{escape_yara_text(v[:500])}"' for k, v in meta if v]
    lines.append("        version = 1")
    lines.append("    strings:")
    for s in kept:
        mods = (" " + " ".join(s["modifiers"])) if s["modifiers"] else ""
        lines.append(f"        ${s['id']} = {s['literal']}{mods}")
    lines += ["    condition:", f"        {condition}", "}"]

    rationale = str(spec.get("rationale", "")).strip()[:2000]
    if rationale_extra:
        rationale = f"{rationale} {rationale_extra}".strip()
    return {
        "rule_text": "\n".join(lines),
        "rule_name": name,
        "rationale": rationale or None,
        "relaxed": rationale_extra is not None,
        "notes": notes,
        "n_strings": len(kept),
        "n_dropped": len(dropped),
        "grounded_ratio": round(len(kept) / total, 3) if total else 0.0,
        "condition_type": "n_of" if re.fullmatch(r"(\d+|all|any) of them", condition)
                          else "expression",
        "n_required": final["n_required"],
    }

# ── Tiered building (Phase 2C) ───────────────────────────────────────────────
TIER_PREFIX = {"strong": "s_strong", "medium": "s_med", "weak": "s_weak"}
FP_ORDER = {"low": 0, "medium": 1, "high": 2}

def default_assess(strings: list[dict]) -> list[dict]:
    """Classification only (no threat intel, no benign corpus)."""
    return [{"kind": classify_string(s["value"]) if s["string_type"] == "text" else "generic_text",
             "ti": None, "benign_hits": 0, "files": 0} for s in strings]

def fires_with_only(condition: str, string_ids: list[str], allowed: list[str]) -> bool:
    """True if the condition can be satisfied when only `allowed` strings
    match (e.g. only the weak ones). Unparseable conditions count as True."""
    try:
        tree = _Parser(condition).parse()
    except ConditionError:
        return True
    return _evaluate(tree, set(allowed), string_ids)

def tier_condition(strong: list[str], medium: list[str], weak: list[str], *,
                   n_hint: int = 2, require_more: bool = False) -> tuple[str, str, int]:
    """(condition, confidence, N) built from string tiers:
    - at least 1 strong OR 2 medium (so no single IOC is required on its
      own: a variant with one changed IOC still matches), AND at least N
      strings in total; tightened rules need 2 strong when they have them;
    - weak strings only ever add to a match, never satisfy it alone;
    - only weak strings: low confidence, and N >= 3.
    N >= 2, capped by the ratio rule for 5+ strings. The confidence here is
    the tier level only; intel.confidence.calibrate() decides the rule's."""
    total = len(strong) + len(medium) + len(weak)
    cap = max_required_strings(total) or total
    n = max(2, n_hint or 2)
    n = max(2, min(n, cap))
    if require_more:
        n = min(total, n + 1)
    # every string must appear in the condition (YARA rejects unreferenced
    # strings), so a tier clause that doesn't cover all of them is always
    # followed by "and N of them"
    if strong:
        k = 2 if (require_more and len(strong) >= 2) else 1
        if n >= total:
            return "all of them", "high", total
        clause = "$s_strong_1" if len(strong) == 1 else f"{k} of ($s_strong_*)"
        if k == 1 and len(medium) >= 2:
            clause = f"({clause} or 2 of ($s_med_*))"
        n = max(n, k)
        if len(strong) == total:
            return n_of_condition(n, total), "high", n
        return f"{clause} and {n_of_condition(n, total)}", "high", n
    if len(medium) >= 2:
        clause = "2 of ($s_med_*)" if len(medium) > 2 else "all of ($s_med_*)"
        if len(medium) == total:
            return n_of_condition(max(n, 2), total), "medium", max(n, 2)
        return f"{clause} and {n_of_condition(n, total)}", "medium", n
    if len(medium) == 1:
        return f"$s_med_1 and {n_of_condition(n, total)}", "medium", n
    n = min(total, max(3, math.ceil(0.6 * total)))
    return n_of_condition(n, total), "low", n

def fp_risk_for(strings: list[dict], confidence: str, guard: str, condition: str) -> tuple[str, str]:
    ids = [s["id"] for s in strings]
    weak = [s["id"] for s in strings if s["tier"] == "weak"]
    if confidence == "low" or (weak and fires_with_only(condition, ids, weak)):
        return "high", "only weak strings (API names, commands or generic text) support the rule"
    benign = [s for s in strings if s.get("benign_hits")]
    if benign:
        return "medium", (f"{len(benign)} string(s) also appear in clean files "
                          f"({', '.join(repr(s['value'][:25]) for s in benign[:3])})")
    if confidence == "medium":
        return "medium", "no strong string: relies on medium-strength indicators"
    if not guard:
        return "medium", "no file-type check, so any file type can match"
    return "low", "needs a strong string not found in clean files, plus a file-type check"

def _meta_lines(meta: list[tuple[str, str]]) -> list[str]:
    return [f'        {k} = "{escape_yara_text(str(v)[:500])}"' for k, v in meta if v]

# ── Phase 3A limits (see README "Rule strength") ─────────────────────────────
RULE_MAX_WEAK = int(os.getenv("RULE_MAX_WEAK", "4"))
RULE_MAX_STRINGS = int(os.getenv("RULE_MAX_STRINGS", str(MAX_STRINGS)))
RULE_MIN_STRONG_MEDIUM = int(os.getenv("RULE_MIN_STRONG_MEDIUM", "4"))
STRING_MAX_LEN = int(os.getenv("STRING_MAX_LEN", "80"))
WEAK_OVER_STRONG_MEDIUM = 2   # weak strings never exceed strong+medium by more
# file names that look like ransom notes: the note gets its own rule
_NOTE_FILE = re.compile(r"(readme|restore|recover|decrypt|how[_-]?to|ransom|instruction|"
                        r"help[_-]?(?:me|decrypt)|!!!)|\.hta$", re.I)
NOTE_GUARD_TYPE = "ransom_note"
TIER_ORDER = {"strong": 0, "medium": 1, "weak": 2}

def encoding_hint(value: str, artifact_text: str) -> Optional[str]:
    """"wide" or "ascii" if the artifact states the string's encoding on the
    line where it appears (e.g. "(UTF-16)"); None if it doesn't say."""
    for line in (artifact_text or "").splitlines():
        if value and value.lower() in line.lower():
            if re.search(r"utf-?16|unicode|\bwide\b", line, re.I):
                return "wide"
            if re.search(r"\bascii\b|utf-?8", line, re.I):
                return "ascii"
    return None

def string_modifiers(s: dict, target_type: str, artifact_text: str) -> list[str]:
    """Modifiers for a text string, set by code:
    - Windows PE and ransom notes: "ascii wide" (Windows programs often keep
      text as UTF-16), unless the artifact names one encoding for it;
    - nocase only where case doesn't matter (domains, URLs, file names and
      paths, registry keys, file extensions: DNS and Windows ignore case);
    - fullword only for API names."""
    if s.get("string_type", "text") != "text":
        return list(s.get("modifiers") or [])
    mods = []
    if target_type in ("windows_pe", NOTE_GUARD_TYPE, "unknown", "", None):
        # unknown target: it may well be a Windows file, and "wide" costs little
        hint = encoding_hint(s["value"], artifact_text)
        mods += [hint] if hint else ["ascii", "wide"]
    if s["kind"] in NOCASE_KINDS:
        mods.append("nocase")
    if s["kind"] == "api_name":
        mods.append("fullword")
    return mods

def versioned_family(name: Optional[str], artifact_text: str) -> Optional[str]:
    """The family label as the report gives it, with its version:
    "LockBit" -> "LockBit 2.0" when the artifact says "LockBit 2.0"."""
    if not name or re.search(r"\d", name):
        return name
    m = re.search(rf"\b{re.escape(name)}[ _-]?(?:v(?:ersion)?\s*)?\d+(?:\.\d+)*\b",
                  artifact_text or "", re.I)
    return m.group(0) if m else name

def _candidate_literal(value: str) -> str:
    return f'"{escape_yara_text(value)}"'

RULE_MAX_PER_KIND = int(os.getenv("RULE_MAX_PER_KIND", "2"))
RULE_TARGET_KINDS = 3   # aim for at least this many kinds when the artifact has them

def _pick_rank(s: dict) -> tuple:
    """Best first: tier, TI-verified for the family, the model's own, clean, longer."""
    return (TIER_ORDER[s["tier"]],
            0 if (s.get("ti") or {}).get("verdict") == "verified_family" else 1,
            0 if s.get("source") == "model" else 1,
            s.get("benign_hits") or 0, -len(s["value"]))

def select_diverse(model: list[dict], spare: list[dict], *, min_sm: int, max_strings: int,
                   per_kind: int = RULE_MAX_PER_KIND,
                   target_kinds: int = RULE_TARGET_KINDS) -> tuple[list[dict], dict]:
    """Choose strings across different kinds (so one changed kind of IOC, e.g.
    new onion addresses, doesn't break the rule):
    1. the model's strong/medium strings, at most `per_kind` of each kind;
    2. every strong candidate whose kind still has room, and the best
       strong/medium candidate of each kind not used yet (an unused kind always
       beats a 3rd string of a used kind);
    3. top up to `min_sm` strong/medium strings, still within the kind cap;
    4. the model's weak strings, within the kind cap.
    Onion addresses are one kind whether written as a URL or a host, and a
    network IOC that contains (or is part of) a chosen one is the same IOC,
    so it is left out. Never more than `max_strings`. Returns (chosen, {id(s): reason}
    for the strings left out by the kind cap or as duplicates)."""
    chosen, count, left_out = [], {}, {}
    def kind_of(s):
        return "onion" if ".onion" in s["value"].lower() else s["kind"]
    def room(s):
        return count.get(kind_of(s), 0) < per_kind
    network = ("url", "domain", "ip", "email")
    def same_ioc(s):
        # "http://x.onion" and "x.onion" are one address; a file extension
        # inside a registry key is not the same evidence, so network IOCs only
        if s["kind"] not in network:
            return None
        v = s["value"].lower()
        return next((c for c in chosen if c["kind"] in network
                     and (v in c["value"].lower() or c["value"].lower() in v)), None)
    def take(s, added=False):
        chosen.append(dict(s, added=True) if added else s)
        count[kind_of(s)] = count.get(kind_of(s), 0) + 1
    def n_sm():
        return sum(1 for s in chosen if s["tier"] != "weak")
    def cap_out(s):
        dup = same_ioc(s)
        left_out[id(s)] = (f"same indicator as {dup['value'][:40]!r}, already in the rule" if dup
                           else f"kind cap: the rule already has {per_kind} {kind_of(s)} "
                                f"string(s); other kinds are preferred")
    def usable(s):
        return len(chosen) < max_strings and room(s) and not same_ioc(s)
    for s in sorted([s for s in model if s["tier"] != "weak"], key=_pick_rank):
        take(s) if usable(s) else cap_out(s)
    spare = sorted(spare, key=_pick_rank)
    taken = set()
    for s in spare:   # 2. diversity
        new_kind = count.get(kind_of(s), 0) == 0
        if usable(s) and (s["tier"] == "strong" or new_kind):
            take(s, True)
            taken.add(id(s))
    for s in spare:   # 3. top up
        if n_sm() >= min_sm:
            break
        if id(s) not in taken and usable(s):
            take(s, True)
            taken.add(id(s))
    for s in spare:
        if id(s) not in taken and (not room(s) or same_ioc(s)):
            cap_out(s)
    for s in sorted([s for s in model if s["tier"] == "weak"], key=_pick_rank):
        take(s) if usable(s) else cap_out(s)
    return chosen, left_out

def benign_context_values(indicators, candidates=None) -> set:
    """Values the NLP stage labelled benign-context (lower case)."""
    out = {str(i.get("value", "")).strip().lower() for i in indicators or []
           if i.get("context") == "benign"}
    out |= {str(c.get("value", "")).strip().lower() for c in candidates or []
            if c.get("context") == "benign"}
    return {v for v in out if v}

def benign_context(value: str, benign_values: set) -> bool:
    """The string is a benign-context indicator, or part of one / contains one
    ("svchost.exe" and "C:\\Windows\\System32\\svchost.exe")."""
    v = (value or "").strip().lower()
    return any(v == b or (len(b) >= 4 and len(v) >= 4 and (b in v or v in b))
               for b in benign_values)

def build_tiered(spec: dict, kept: list[dict], indicators: list[dict], artifact_text: str, *,
                 notes: list[str], n_dropped: int, total: int, fallback_name: str, date: str,
                 generated_by: str, assess=None, map_mitre=None, exclude_values=(),
                 require_more: bool = False, benign_drop_ratio: float = 0.05,
                 target_family: Optional[str] = None, ungrounded=(),
                 candidates: Optional[list[dict]] = None, map_observed=None,
                 references: Optional[dict[str, list[str]]] = None,
                 max_weak: Optional[int] = None, max_strings: Optional[int] = None,
                 min_strong_medium: Optional[int] = None,
                 string_max_len: Optional[int] = None,
                 max_per_kind: Optional[int] = None) -> dict:
    """See build_rule(policy="tiered").

    `assess(strings)` returns per string {"kind", "ti" (verdict dict or None),
    "benign_hits", "files"}; `map_mitre(strings, family)` returns
    intel.attack.mitre_mapping() output (detected techniques);
    `map_observed(detected_ids, family)` returns intel.attack.observed_behaviours();
    `candidates` is intel.candidates.extract_candidates() output, used to top
    up weak rules and for the kept/dropped report; `references` maps a value to the
    threat-intel links behind the verdicts (meta "reference")."""
    max_weak = RULE_MAX_WEAK if max_weak is None else max_weak
    max_strings = RULE_MAX_STRINGS if max_strings is None else max_strings
    min_sm = RULE_MIN_STRONG_MEDIUM if min_strong_medium is None else min_strong_medium
    max_len = STRING_MAX_LEN if string_max_len is None else string_max_len
    per_kind = RULE_MAX_PER_KIND if max_per_kind is None else max_per_kind
    report = []   # every candidate string: kept / dropped, and why

    def record(value, kind, source, status, reason, tier=None):
        report.append({"value": value, "kind": kind, "source": source, "status": status,
                       "tier": tier, "reason": reason})

    if not kept:
        # the model made everything up: ask it to repair rather than quietly
        # building a rule only from the artifact's candidates
        raise BuildError("none of the strings appear in the artifact "
                         "(copy string values exactly from the indicators or excerpt)")
    for value in ungrounded:
        record(value, classify_string(value), "model", "dropped",
               "not found in the artifact (the model made it up or changed it)")

    # 1. the pool: the model's grounded strings, then the artifact's candidates
    pool, seen = [], set()
    for s in kept:
        value, literal = s["value"], s["literal"]
        if s["kind"] == "text":
            short = shorten_user_path(value)
            if short:
                notes.append(f"shortened {value[:40]!r} to the file name {short!r}")
                value, literal = short, _candidate_literal(short)
        if value.lower() in seen:
            continue
        seen.add(value.lower())
        pool.append({"literal": literal, "modifiers": s["modifiers"], "value": value,
                     "string_type": s["kind"], "source": "model"})
    for c in candidates or []:
        if c.get("unusable"):
            record(c["value"], c["kind"], c["source"], "dropped", c.get("note") or "unusable")
            continue
        if c["value"].lower() in seen:
            continue
        seen.add(c["value"].lower())
        pool.append({"literal": _candidate_literal(c["value"]), "modifiers": [],
                     "value": c["value"], "string_type": "text", "source": c["source"]})

    # 2. classify, drop what can't work, tier the rest
    # (an indicator the report calls legitimate / benign is never strong)
    benign_values = benign_context_values(indicators, candidates)
    infos = (assess or default_assess)(
        [{"value": s["value"], "string_type": s["string_type"]} for s in pool])
    excluded = {str(v).lower() for v in exclude_values}
    rated = []
    for s, info in zip(pool, infos):
        kind = context_kind(s["value"], info["kind"], artifact_text) \
            if s["string_type"] == "text" else info["kind"]
        hits, files = info.get("benign_hits") or 0, info.get("files") or 0
        verdict = (info.get("ti") or {}).get("verdict", "unknown")
        drop = None
        if s["value"].lower() in excluded:
            drop = "it matched clean files in the benign scan (tightening)"
        elif kind == "hash":
            drop = ("a file hash can't appear inside the file it identifies "
                    "(used only as threat-intel evidence for the family)")
        elif s["string_type"] == "text" and brittle_reason(s["value"], kind, max_len,
                                                           artifact_text):
            drop = brittle_reason(s["value"], kind, max_len, artifact_text)
        elif len(s["value"].encode()) < 4 and s["string_type"] == "text":
            drop = "shorter than 4 bytes"
        elif files and hits / files >= benign_drop_ratio:
            drop = f"in {hits} of {files} clean files (>= {benign_drop_ratio:.0%})"
        if drop:
            record(s["value"], kind, s["source"], "dropped", drop)
            if s["source"] == "model":
                notes.append(f"dropped {s['value'][:40]!r}: {drop}")
            continue
        tier, why = tier_for(s["value"], kind, ti_verdict=verdict, benign_hits=hits)
        if tier == "strong" and benign_context(s["value"], benign_values):
            tier, why = "medium", (f"{why}; capped at medium: the report mentions it in a "
                                   f"benign context (NLP)")
        rated.append(dict(s, kind=kind, tier=tier, tier_reason=why, benign_hits=hits,
                          ti=info.get("ti")))

    # 3. choose across kinds: the model's strings and strong/medium candidates
    chosen, kind_capped = select_diverse(
        [s for s in rated if s["source"] == "model"],
        [s for s in rated if s["source"] != "model" and s["tier"] != "weak"],
        min_sm=min_sm, max_strings=max_strings, per_kind=per_kind)
    n_sm = sum(1 for s in chosen if s["tier"] != "weak")
    kinds = {s["kind"] for s in chosen}
    if len(kinds) < RULE_TARGET_KINDS:
        notes.append(f"the rule covers {len(kinds)} kind(s) of string "
                     f"({', '.join(sorted(kinds))}): the artifact has no usable strong/medium "
                     f"strings of other kinds")
    # weak strings: the most specific few, never more than strong+medium + 2
    weak = sorted([s for s in chosen if s["tier"] == "weak"],
                  key=lambda s: (s["benign_hits"], -len(s["value"])))
    weak_cap = min(max_weak, n_sm + WEAK_OVER_STRONG_MEDIUM)
    cut = {id(s) for s in weak[weak_cap:]}
    chosen = [s for s in chosen if id(s) not in cut]
    chosen.sort(key=lambda s: TIER_ORDER[s["tier"]])
    over = {id(s) for s in chosen[max_strings:]}
    chosen = [s for s in chosen if id(s) not in over]
    chosen_values = {s["value"].lower() for s in chosen}
    for s in rated:
        if s["value"].lower() in chosen_values:
            continue
        if id(s) in over:
            reason = f"over the {max_strings}-string limit"
        elif id(s) in cut:
            reason = f"weak-string cap: at most {weak_cap} weak strings"
        elif id(s) in kind_capped:
            reason = kind_capped[id(s)]
        elif s["tier"] == "weak":
            reason = "weak (only adds to a match), and not chosen by the model"
        else:
            reason = "not needed: the rule already has enough strong/medium strings"
        record(s["value"], s["kind"], s["source"], "not_used", reason, s["tier"])
    if len(chosen) < 2:
        raise BuildError("fewer than 2 usable strings remain after removing strings that "
                         "are common in clean files, brittle or made up - give more "
                         "specific strings")
    for s in chosen:
        record(s["value"], s["kind"], s["source"], "kept",
               ("added from the artifact: " if s.get("added") else "") + s["tier_reason"],
               s["tier"])
    added = [s for s in chosen if s.get("added")]
    if added:
        notes.append(f"added {len(added)} strong/medium string(s) from the artifact so the rule "
                     f"does not depend on one IOC: "
                     + ", ".join(repr(s["value"][:30]) for s in added[:5]))

    # 4. target type, and a companion ransom-note rule when there is note evidence
    raw_family = target_family or str(spec.get("target_family") or "").strip() or None
    family = versioned_family(raw_family, artifact_text)
    detection = detect_target_type(chosen, artifact_text)
    main_type = detection["type"]
    def note_file(s):
        return s["kind"] in ("file_name", "file_path") and \
            bool(_NOTE_FILE.search(re.split(r"[\\/]", s["value"])[-1]))
    note_signals = [s for s in rated if is_note_string(s["value"], s["kind"]) or note_file(s)]
    # the note rule mixes kinds too: note file names (notes and droppers name
    # them), note phrases, and at most 2 onion addresses / e-mails
    note_strings, _ = select_diverse(
        [], [s for s in note_signals if s["tier"] != "weak"], min_sm=min_sm,
        max_strings=max_strings, per_kind=per_kind)
    note_strings = [dict(s, added=False) for s in note_strings]
    companion = {"generated": False, "reason": None}
    blocks = [("main", chosen, main_type)]
    if main_type in ("windows_pe", "linux_elf") and note_signals:
        if len(note_strings) >= 2:
            blocks.append(("note", note_strings, NOTE_GUARD_TYPE))
            companion = {"generated": True,
                         "reason": "ransom-note evidence: " + ", ".join(
                             sorted({s['kind'] for s in note_signals}))}
        else:
            companion["reason"] = (f"note evidence found ({len(note_signals)} string(s)) but only "
                                   f"{len(note_strings)} usable note-content string(s); a note "
                                   f"rule needs 2")
            notes.append(f"no companion ransom-note rule: {companion['reason']}")
    elif main_type == NOTE_GUARD_TYPE:
        companion["reason"] = "the artifact itself is a ransom note: one note rule"
    target_type = " + ".join(b[2] for b in blocks)

    base_name, name_notes = clean_rule_name(str(spec.get("rule_name", "")), artifact_text,
                                            fallback_name, [])
    notes += name_notes
    level = str(spec.get("threat_level", "medium")).lower()
    if level not in THREAT_LEVELS:
        level = "medium"
    try:
        n_hint = int((spec.get("condition") or {}).get("n") or 2)
    except (TypeError, ValueError, AttributeError):
        n_hint = 2
    description = str(spec.get("description", "")).strip() or "Generated by SmartYARA"
    if family and family.lower() not in description.lower():
        description = f"{description.rstrip('.')} ({family})."
    # threat-intel links for the rule's strings and the hashes used as family evidence
    evidence_values = [s["value"] for s in chosen] + [
        r["value"] for r in report if r["kind"] == "hash"]
    references = list(dict.fromkeys(link for v in evidence_values
                                    for link in (references or {}).get(v, []) if link))

    texts, block_info, all_strings, mitre_all = [], [], [], {}
    for label, strs, ttype in blocks:
        # ids are per block: the same string (e.g. an onion address) can be in both
        ordered = sorted(strs, key=lambda s: TIER_ORDER[s["tier"]])
        block_strings = []
        counters = {"strong": 0, "medium": 0, "weak": 0}
        for s in ordered:
            counters[s["tier"]] += 1
            mods = string_modifiers(s, ttype, artifact_text)
            block_strings.append(dict(s, id=f"{TIER_PREFIX[s['tier']]}_{counters[s['tier']]}",
                                      block=label, modifiers=mods))
        by_tier = {t: [s["id"] for s in block_strings if s["tier"] == t] for t in TIER_PREFIX}
        # the model's N is for the main rule; a note rule needs any 2 note strings
        core, tier_level, n = tier_condition(by_tier["strong"], by_tier["medium"],
                                             by_tier["weak"],
                                             n_hint=n_hint if label == "main" else 2,
                                             require_more=require_more)
        guard = guard_for(ttype)
        condition = f"{guard} and ({core})" if guard else core
        fp, fp_reason = fp_risk_for(block_strings, tier_level, guard, condition)
        mitre = (map_mitre([{"id": s["id"], "value": s["value"], "kind": s["kind"]}
                            for s in block_strings], family)
                 if map_mitre else {"techniques": [], "notes": []})
        technique_ids = [t["id"] for t in mitre["techniques"]]
        for t in mitre["techniques"]:
            merged = mitre_all.setdefault(t["id"], dict(t, evidence=[]))
            merged["evidence"] += [dict(e, block=label) for e in t["evidence"]]
        notes += [n_ for n_ in mitre.get("notes", []) if n_ not in notes]
        # code-set confidence: never "high" before a SIEM-lab test (Phase 3B)
        n_sm_block = len(by_tier["strong"]) + len(by_tier["medium"])
        static_ok = tier_level != "low" and not any(
            (s.get("ti") or {}).get("verdict") == "verified_other_family" and family
            for s in block_strings)
        confidence, confidence_reason = calibrate(
            n_strong_medium=n_sm_block, benign_hits=None, static_ok=static_ok,
            ti_verified=sum(1 for s in block_strings
                            if (s.get("ti") or {}).get("verdict") == "verified_family"),
            static_problems=["only weak strings"] if tier_level == "low" else
            ["a string is linked to another family"])

        name = base_name if label == "main" else f"{base_name}_RansomNote"[:MAX_RULE_NAME]
        if label == "main" and re.sub(r"[_0-9]", "", base_name).lower().startswith("smartyara") \
                and technique_ids:
            # generic name: rebuild it with the behaviours we now know
            name, _ = clean_rule_name("", artifact_text, fallback_name, technique_ids)
            base_name = name
        tags = []
        for t in list(spec.get("tags") or []) + [t.replace(".", "_") for t in technique_ids]:
            tag = _identifier(str(t), "", 40)
            if tag and tag not in tags:
                tags.append(tag)
        meta = [("description", description if label == "main"
                 else f"Ransom note dropped by {family or 'the same malware'}"),
                ("author", "SmartYARA"), ("date", date or datetime.now().strftime("%Y-%m-%d")),
                ("generated_by", generated_by), ("threat_level", level),
                ("malware_family", family or ""), ("target_type", ttype),
                # code-set; "estimated" until a dataset/lab test measures it
                ("confidence", confidence), ("fp_risk", f"{fp} (estimated)"),
                ("mitre_attack", ", ".join(technique_ids)),
                ("reference", " ".join(references[:5]))]
        lines = [f"rule {name}{' : ' + ' '.join(tags[:MAX_TAGS]) if tags else ''} {{",
                 "    meta:"] + _meta_lines(meta) + ["        version = 1", "    strings:"]
        for s in block_strings:
            mods = (" " + " ".join(s["modifiers"])) if s["modifiers"] else ""
            lines.append(f"        ${s['id']} = {s['literal']}{mods}")
        lines += ["    condition:", f"        {condition}", "}"]
        texts.append("\n".join(lines))
        check = analyze_condition(condition, [s["id"] for s in block_strings])
        block_info.append({"name": name, "label": label, "target_type": ttype,
                           "condition": condition, "core_condition": core,
                           "confidence": confidence, "confidence_reason": confidence_reason,
                           "tier_level": tier_level,
                           "fp_risk": fp, "fp_risk_reason": fp_reason,
                           "n_strings": len(block_strings), "n_required": check["n_required"],
                           "counts": {t: len(ids) for t, ids in by_tier.items()}})
        all_strings += block_strings

    detected = sorted(mitre_all.values(), key=lambda t: t["id"])
    observed = (map_observed([t["id"] for t in detected], family)
                if map_observed else {"techniques": [], "notes": []})
    main_block = block_info[0]
    worst = max(block_info, key=lambda b: FP_ORDER[b["fp_risk"]])
    rationale = str(spec.get("rationale", "")).strip()[:2000]
    extra = [f"Target file type: {detection['reason']}.", main_block["confidence_reason"]]
    if len(blocks) == 2:
        extra.append("Two rules: one for the binary and a companion rule for its ransom note.")
    if observed["techniques"]:
        extra.append("Observed in the artifact but not detected by the rule's strings: "
                     + ", ".join(f"{t['id']} {t['name']}" for t in observed["techniques"][:6])
                     + ".")
    return {
        "rule_text": "\n\n".join(texts),
        "rule_name": main_block["name"],
        "rationale": " ".join([rationale] + extra).strip() or None,
        "relaxed": False,
        "notes": notes,
        "n_strings": len(chosen),
        "n_dropped": n_dropped,
        "grounded_ratio": round(len(kept) / total, 3) if total else 0.0,
        "condition_type": "tiered",
        "n_required": main_block["n_required"],
        "confidence": main_block["confidence"],
        "confidence_reason": main_block["confidence_reason"],
        "fp_risk": worst["fp_risk"],
        "fp_risk_reason": worst["fp_risk_reason"],
        "target_type": target_type,
        "target_type_reason": detection["reason"],
        "target_family": family,
        "strings": all_strings,
        "blocks": block_info,
        "mitre": detected,
        "observed": observed["techniques"],
        "candidates": report,
        "companion": companion,
        "references": references,
    }

# ── Metrics for any rule text (raw LLM output, template, built rules) ────────
def analyze_rule_text(rule_text: str, indicators: list[dict], artifact_text: str) -> dict:
    """n_strings, grounded_ratio, condition_type and n_required for a rule,
    whoever wrote it. Uses plyara to read the rule."""
    out = {"n_strings": 0, "grounded_ratio": 0.0, "condition_type": None, "n_required": None}
    try:
        import plyara
        rules = plyara.Plyara().parse_string(rule_text)
    except Exception:
        return out
    if not rules:
        return out
    rule = rules[0]
    strings = rule.get("strings") or []
    hay = _haystack(indicators, artifact_text)
    hay_lower, data = hay.lower(), hay.encode("utf-8", "ignore")
    grounded = 0
    for s in strings:
        value, stype = s.get("value", ""), s.get("type")
        if stype == "byte":
            body = _normalise_hex(value)
            grounded += bool(body and _hex_grounded(body, data))
        elif stype == "regex":
            pattern, nocase = _split_regex(value)
            grounded += _regex_grounded(pattern, nocase or "nocase" in (s.get("modifiers") or []),
                                        hay)
        else:
            unescaped = value.encode("utf-8").decode("unicode_escape", "ignore") \
                if "\\" in value else value
            grounded += _ground_text(unescaped, hay_lower) is not None
    ids = [s["name"].lstrip("$") for s in strings]
    condition = " ".join(rule.get("condition_terms") or []) or rule.get("raw_condition", "")
    condition = re.sub(r"^\s*condition\s*:\s*", "", condition)
    check = analyze_condition(condition, ids)
    out.update({
        "n_strings": len(strings),
        "grounded_ratio": round(grounded / len(strings), 3) if strings else 0.0,
        "condition_type": "n_of" if re.fullmatch(r"\s*(\d+|all|any) of them\s*", condition)
                          else "expression",
        "n_required": check["n_required"],
    })
    return out
