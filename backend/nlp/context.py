"""Sentence-level context of an indicator: malicious / benign / unclear.

The unit is the sentence (spaCy) cut at line breaks that start a new item
(a bullet, a "Key:" line, a blank line), so a wrapped sentence stays whole
but list items don't leak into each other. Inside the unit, the cue word
NEAREST to the indicator decides: "C2", "dropped", "beacon", "payload",
"persistence", "exfiltrates" ... -> malicious; "legitimate", "benign",
"whitelisted", "signed by Microsoft" ... -> benign. A negation within the
three words before a cue flips it ("not malicious" -> benign, "not
legitimate" -> malicious). Cue words inside an indicator ("c2" in
"c2-update.top") don't count. No cue -> unclear.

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
    r"backdoor\w*", r"implant\w*", r"inject(?:s|ed|ion|ing)?", r"download(?:s|ed|er)",
    r"stag(?:er|ed|ing)", r"loader", r"encrypt(?:s|ed|ion)?", r"ransom", r"attackers?",
    r"threat actors?", r"phishing", r"exploit(?:s|ed|ation)?", r"suspicious", r"iocs?",
    r"indicators? of compromise", r"compromised?", r"connects? to", r"contact(?:s|ed)",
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
    r"part of (?:windows|the operating system)", r"not related", r"unrelated",
]
NEGATIONS = {"not", "no", "never", "without", "non", "isn't", "wasn't", "aren't",
             "weren't", "doesn't", "don't", "didn't", "nor", "neither"}

_CUE_RE = re.compile(
    r"\b(?:" + "|".join(f"(?P<b{i}>{c})" for i, c in enumerate(BENIGN_CUES)) + "|"
    + "|".join(f"(?P<m{i}>{c})" for i, c in enumerate(MALICIOUS_CUES)) + r")\b", re.I)
_WORD = re.compile(r"[A-Za-z']+")
# a line that starts a new item: blank, bullet, numbered, "Key:" or a heading
_NEW_ITEM = re.compile(r"^\s*(?:$|[-*•>#]|\d+[.)]\s|\[|[A-Z][\w /()-]{0,40}:\s)")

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

def label_occurrence(text: str, start: int, end: int, unit: tuple[int, int],
                     ioc_spans: list[tuple[int, int]]) -> tuple[str, Optional[str]]:
    """(label, cue) for one occurrence; ioc_spans: all indicator spans in the
    text (cue words inside an indicator are ignored)."""
    lo, hi = unit
    best = None
    for m in _CUE_RE.finditer(text, lo, hi):
        cs, ce = m.span()
        if any(s < ce and cs < e for s, e in ioc_spans):
            continue
        polarity = "benign" if any(k.startswith("b") and v for k, v in m.groupdict().items()) \
            else "malicious"
        cue = m.group()
        if _negated(text, cs, lo):
            polarity = "malicious" if polarity == "benign" else "benign"
            cue = f"not {cue}"
        dist = cs - end if cs >= end else start - ce
        if best is None or max(dist, 0) < best[0]:
            best = (max(dist, 0), polarity, cue)
        elif max(dist, 0) == best[0] and polarity != best[1]:
            best = (best[0], "unclear", None)
    if best is None:
        return "unclear", None
    return best[1], best[2]

def combine(labels: list[str]) -> str:
    s = set(labels)
    if "benign" in s and "malicious" not in s:
        return "benign"
    if "malicious" in s and "benign" not in s:
        return "malicious"
    return "unclear"
