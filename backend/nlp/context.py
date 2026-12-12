"""Sentence-level context of an indicator: malicious / benign / unclear.

The unit is the sentence (spaCy) cut at line breaks that start a new item
(a bullet, a "Key:" line, a blank line), so a wrapped sentence stays whole
but list items don't leak into each other. The unit is split into clauses
at ";", "but", "whereas", "while", "although", "however".

Cues come in three strengths:
  strong malicious  "C2", "beacon", "exfiltrates", "dropped", "payload",
                    "persistence", "ransom", "malware", "inject" ...
  benign            "legitimate", "benign", "whitelisted", "signed by
                    Microsoft", "false positive", "expected traffic" ...
  weak (activity)   "contacts", "connects to", "resolves", "uses", "reads",
                    "queries", "downloads" ... say what happened, not that
                    it was malicious: on their own -> unclear
A negation within the three words before a cue flips it ("not malicious"
-> benign, "not legitimate" -> malicious). Cue words inside an indicator
("c2" in "c2-update.top") don't count.

Decision for one occurrence, in this order:
 1. Descriptors that REFER to the indicator decide: a cue right before it
    ("the legitimate svchost.exe"), an appositive (", which is a legitimate
    Microsoft update server"), a copula ("teams_helper.exe is whitelisted",
    "x.exe is not malicious") or a following clause about it ("...;
    both are legitimate services"). If they disagree, benign wins: "the
    legitimate explorer.exe is abused" describes a legitimate file.
 2. Otherwise the nearest strong or benign cue in the indicator's own clause
    (ignoring descriptors that belong to another indicator; a tie is
    unclear).
 3. Otherwise unclear (a weak activity verb is reported as the cue).

When an indicator occurs several times: benign if some occurrence is benign
and none malicious, malicious in the opposite case, otherwise unclear.
Nothing here is specific to a malware family.
"""
import re
from typing import Optional

MALICIOUS_CUES = [
    r"c2", r"c&c", r"cnc", r"command[- ]and[- ]control", r"beacon\w*", r"callback\w*",
    r"call(?:s|ed)? home", r"drop(?:s|ped|per|ping)?", r"payloads?", r"exfiltrat\w*",
    r"persist(?:s|ence|ent)?", r"malicious", r"malware", r"ransomware", r"trojan\w*",
    r"backdoor\w*", r"implant\w*", r"inject(?:s|ed|ion|ing)?", r"downloader",
    r"stag(?:er|ed|ing)", r"loader", r"encrypt(?:s|ed|ion)?", r"ransom", r"attackers?",
    r"threat actors?", r"phishing", r"exploit(?:s|ed|ation)?", r"suspicious", r"iocs?",
    r"indicators? of compromise", r"compromised?",
    r"keylog\w*", r"steal(?:s|er|ing)?", r"stolen", r"harvest\w*", r"credential theft",
    r"masquerad\w*", r"impersonat\w*", r"spoof\w*", r"obfuscat\w*", r"evil", r"rogue",
    r"lateral movement", r"privilege escalation", r"deletes? shadow", r"wiper",
    r"mining", r"miner", r"botnet", r"infect\w*", r"abus(?:e|es|ed|ing)", r"hijack\w*",
]
BENIGN_CUES = [
    r"legitimate(?:ly)?", r"legit", r"benign", r"whitelist(?:ed)?", r"allow-?list(?:ed)?",
    r"trusted", r"harmless", r"signed by microsoft", r"microsoft[- ]signed",
    r"(?:validly |digitally )?signed (?:binary|file|executable|driver)", r"false positives?",
    r"known[- ]good", r"genuine", r"built-in", r"standard windows", r"default windows",
    r"normal (?:system )?(?:process|file|binary|traffic)", r"clean (?:file|binary|sample)",
    r"expected (?:behaviou?r|traffic)", r"(?:windows|system) (?:component|utility)",
    r"part of (?:windows|the operating system)",
]
# activity verbs: they say what happened, not that it was malicious
WEAK_CUES = [
    r"contact(?:s|ed|ing)?", r"connect(?:s|ed|ing)? to", r"resolv(?:es|ed|ing)",
    r"us(?:es|ed|ing)", r"reads?", r"query|quer(?:ies|ied|ying)", r"opens?|opened",
    r"access(?:es|ed)?", r"download(?:s|ed|ing)?", r"sends?|sent", r"requests?|requested",
    r"visit(?:s|ed)?", r"runs?|ran|launch(?:es|ed)?", r"writes?|wrote|written",
]
NEGATIONS = {"not", "no", "never", "without", "non", "isn't", "wasn't", "aren't",
             "weren't", "doesn't", "don't", "didn't", "nor", "neither"}

_CUE_RE = re.compile(
    r"\b(?:" + "|".join(f"(?P<b{i}>{c})" for i, c in enumerate(BENIGN_CUES)) + "|"
    + "|".join(f"(?P<m{i}>{c})" for i, c in enumerate(MALICIOUS_CUES)) + r")\b", re.I)
_WEAK_RE = re.compile(r"\b(?:" + "|".join(WEAK_CUES) + r")\b", re.I)
_WORD = re.compile(r"[A-Za-z']+")
# a line that starts a new item: blank, bullet, numbered, "Key:" or a heading
_NEW_ITEM = re.compile(r"^\s*(?:$|[-*•>#]|\d+[.)]\s|\[|[A-Z][\w /()-]{0,40}:\s)")
_CLAUSE_BREAK = re.compile(r";|\.\s|\b(?:but|whereas|while|although|however)\b", re.I)
_CLOSE = r"[\"'`)\]]*"
_APPOSITIVE = re.compile(rf"{_CLOSE}\s*,?\s*(?:which|that|who)\s+(?:is|are|was|were|"
                         r"appears? to be|seems? to be)\b", re.I)
_COPULA = re.compile(rf"{_CLOSE}\s*(?:\([^)]{{0,40}}\)\s*)?(?:(?:itself|also|here|too)\s+)?"
                     r"(?:is|are|was|were)\b", re.I)
_PRONOUN = re.compile(r"\s*(?:these|those|both|they|all of (?:them|these)|it|this)\s+"
                      r"(?:(?:are|is|were|was)\b|(?:all\s+)?(?:are|is)\b)", re.I)
# between a cue and the indicator it describes: at most two articles, proper
# nouns or plain nouns ("the legitimate Microsoft binary RegAsm.exe")
_GAP_WORD = (r"(?:the|a|an|its|their|this|that|[A-Z][\w.-]*|binary|file|process|tool|service|"
             r"server|domain|host|utility|executable|program|application|app|updater|helper|"
             r"component|library|driver|site|website|address|url)")
_PREMOD_GAP = re.compile(rf"^[\s:\"'(]*(?:{_GAP_WORD}\s+){{0,2}}[\s\"'(]*$")
# "x.exe and y.exe, which are ...": a list shares the last item's descriptor
_LIST_JOIN = re.compile(rf"^{_CLOSE}\s*(?:,\s*(?:and|or)?|and|or|&)\s*$", re.I)
_LEADING_CONJ = re.compile(r"^\s*(?:;|\.\s)?\s*(?:but|whereas|while|although|however)?\s*,?",
                           re.I)

def _negated(text: str, cue_start: int, unit_start: int) -> bool:
    before = text[max(unit_start, cue_start - 40):cue_start]
    if re.search(r"\bnon-?\s*$", before, re.I):
        return True
    words = [w.lower() for w in _WORD.findall(before)][-3:]
    return any(w in NEGATIONS or w.endswith("n't") for w in words)

def unit_bounds(text: str, start: int, end: int, sent_start: int, sent_end: int) -> tuple[int, int]:
    """The sentence [sent_start, sent_end) cut at line breaks that start a new item."""
    lo, hi = sent_start, sent_end
    pos = start
    while True:                                   # walk back over wrapped lines
        nl = text.rfind("\n", lo, pos)
        if nl == -1:
            break
        line = text[nl + 1:text.find("\n", nl + 1) if text.find("\n", nl + 1) != -1 else len(text)]
        prev_end = text[max(lo, nl - 1):nl].rstrip()
        if _NEW_ITEM.match(line) or (prev_end and prev_end[-1] in ".:;!?"):
            lo = nl + 1
            break
        pos = nl
    pos = end
    while True:                                   # and forward
        nl = text.find("\n", pos, hi)
        if nl == -1:
            break
        nxt = text.find("\n", nl + 1)
        line = text[nl + 1:nxt if nxt != -1 else len(text)]
        before = text[max(lo, nl - 1):nl].rstrip()
        if _NEW_ITEM.match(line) or (before and before[-1] in ".:;!?"):
            hi = nl
            break
        pos = nl + 1
    return lo, hi

# ── helpers ──────────────────────────────────────────────────────────────────
def _clauses(text: str, lo: int, hi: int) -> list[tuple[int, int]]:
    """[lo, hi) split at clause breaks (the break belongs to the next clause)."""
    out, start = [], lo
    for m in _CLAUSE_BREAK.finditer(text, lo, hi):
        if m.start() > start:
            out.append((start, m.start()))
        start = m.start()
    out.append((start, hi))
    return out

def _clause_of(clauses, pos: int) -> tuple[int, int]:
    return next((c for c in clauses if c[0] <= pos < c[1]), clauses[-1])

def _inside(spans, s: int, e: int) -> bool:
    return any(a < e and s < b for a, b in spans)

def _cues(text: str, lo: int, hi: int, unit_lo: int, ioc_spans) -> list[tuple]:
    """Strong / benign cues in [lo, hi): [(start, end, polarity, cue text)]."""
    out = []
    for m in _CUE_RE.finditer(text, lo, hi):
        cs, ce = m.span()
        if _inside(ioc_spans, cs, ce):
            continue
        polarity = "benign" if any(k.startswith("b") and v for k, v in m.groupdict().items()) \
            else "malicious"
        cue = m.group()
        if _negated(text, cs, unit_lo):
            polarity = "malicious" if polarity == "benign" else "benign"
            cue = f"not {cue}"
        out.append((cs, ce, polarity, cue))
    return out

def _descriptor_span(text: str, end: int, clause_hi: int, ioc_spans) -> Optional[tuple[int, int]]:
    """The appositive / copula right after an indicator ending at `end`:
    up to the clause end, the next ", " or the next indicator."""
    rest = text[end:clause_hi]
    m = _APPOSITIVE.match(rest) or _COPULA.match(rest)
    if not m:
        return None
    lo = end + m.end()
    hi = clause_hi
    comma = text.find(", ", lo, hi)
    if comma != -1 and _APPOSITIVE.match(rest):
        hi = comma
    nxt = min((s for s, _ in ioc_spans if lo <= s < hi), default=None)
    return (lo, nxt if nxt is not None else hi)

def _referring(text: str, start: int, end: int, unit: tuple[int, int], clauses,
               ioc_spans) -> list[tuple[str, str]]:
    """Descriptors that refer to the indicator at [start, end): [(polarity, cue)]."""
    lo, _ = unit
    clause = _clause_of(clauses, start)
    found = []
    # a cue right before it ("the legitimate svchost.exe")
    for cs, ce, pol, cue in _cues(text, clause[0], start, lo, ioc_spans):
        if _PREMOD_GAP.match(text[ce:start]) and not _inside(ioc_spans, ce, start):
            found.append((pol, cue))
    # ", which is ..." / " is ..." right after it, or after the last item of a
    # list it belongs to ("a.com and b.com, which are expected traffic")
    tail = end
    for _ in range(10):
        span = _descriptor_span(text, tail, clause[1], ioc_spans)
        if span:
            cues = _cues(text, span[0], span[1], lo, ioc_spans)
            if cues:
                found.append(cues[0][2:])
            break
        nxt_ioc = min(((s, e) for s, e in ioc_spans if s >= tail and s < clause[1]), default=None)
        if not nxt_ioc or not _LIST_JOIN.match(text[tail:nxt_ioc[0]]):
            break
        tail = nxt_ioc[1]
    # the next clause is about it: "...; both are legitimate services",
    # "... but it is whitelisted", "...; benign."
    k = clauses.index(clause)
    if k + 1 < len(clauses):
        nxt = clauses[k + 1]
        body = text[nxt[0]:nxt[1]]
        head = body[_LEADING_CONJ.match(body).end():]
        bare = len(_WORD.findall(head)) <= 3 and not _inside(ioc_spans, *nxt)
        if _PRONOUN.match(head) or bare:
            cues = _cues(text, nxt[0], nxt[1], lo, ioc_spans)
            if cues:
                found.append(cues[0][2:])
    return found

def label_occurrence(text: str, start: int, end: int, unit: tuple[int, int],
                     ioc_spans: list[tuple[int, int]]) -> tuple[str, Optional[str]]:
    """(label, cue) for one occurrence; ioc_spans: all indicator spans in the
    text (cue words inside an indicator are ignored)."""
    lo, hi = unit
    clauses = _clauses(text, lo, hi)
    refs = _referring(text, start, end, unit, clauses, ioc_spans)
    if refs:
        benign = [c for p, c in refs if p == "benign"]
        return ("benign", benign[0]) if benign else ("malicious", refs[0][1])
    c_lo, c_hi = _clause_of(clauses, start)
    # descriptors that belong to the other indicators in this clause
    others = [(s, e) for s, e in ioc_spans if c_lo <= s < c_hi and (s, e) != (start, end)
              and not (s <= start and end <= e) and not (start <= s and e <= end)]
    taken = [sp for s, e in others for sp in [_descriptor_span(text, e, c_hi, ioc_spans)] if sp]
    best = None
    for cs, ce, polarity, cue in _cues(text, c_lo, c_hi, lo, ioc_spans):
        if _inside(taken, cs, ce):
            continue
        dist = max(cs - end if cs >= end else start - ce, 0)
        if best is None or dist < best[0]:
            best = (dist, polarity, cue)
        elif dist == best[0] and polarity != best[1]:
            best = (dist, "unclear", None)
    if best is not None:
        return best[1], best[2]
    weak = [m for m in _WEAK_RE.finditer(text, c_lo, c_hi) if not _inside(ioc_spans, *m.span())]
    if weak:
        near = min(weak, key=lambda m: abs(m.start() - start))
        return "unclear", f"{near.group()} (activity only)"
    return "unclear", None

def combine(labels: list[str]) -> str:
    s = set(labels)
    if "benign" in s and "malicious" not in s:
        return "benign"
    if "malicious" in s and "benign" not in s:
        return "malicious"
    return "unclear"
