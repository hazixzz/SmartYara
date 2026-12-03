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

def _ground_text(value: str, hay_lower: str) -> Optional[str]:
    """The form of `value` found in the artifact, or None. Models sometimes
    double the backslashes in paths, so that variant is tried too."""
    for candidate in (value, value.replace("\\\\", "\\")):
        if candidate and candidate.lower() in hay_lower:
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
               generated_by: str = "") -> dict:
    """Turns the model's JSON into YARA text. Returns {"rule_text", "rule_name",
    "rationale", "notes", "n_strings", "n_dropped", "grounded_ratio",
    "condition_type", "n_required", "relaxed"}; raises BuildError if no
    acceptable rule can be made. The rule name and meta (date, author,
    generated_by, version) are set here, not taken from the model."""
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
        elif kind == "regex":
            pattern, nocase = _split_regex(value)
            if nocase and "nocase" not in mods:
                mods.append("nocase")
            if "/" in pattern.replace("\\/", "") or not _regex_grounded(
                    pattern, "nocase" in mods, hay):
                dropped.append(value[:40])
                continue
            literal = f"/{pattern}/"
        else:
            grounded = _ground_text(value, hay_lower)
            if grounded is None:
                dropped.append(value[:40])
                continue
            kind, literal = "text", f'"{escape_yara_text(grounded)}"'
            if grounded != value:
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
        kept.append({"id": sid, "kind": kind, "literal": literal, "modifiers": mods})
        if len(kept) >= MAX_STRINGS:
            break

    total = len([s for s in raw_strings if isinstance(s, dict)])
    if dropped:
        notes.append(f"dropped {len(dropped)} string(s) not found in the artifact: "
                     + ", ".join(repr(d) for d in dropped[:5]))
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
