"""Clean text extracted from a PDF before the NLP stage sees it.

PDF text comes out page by page with the layout's line breaks: long URLs,
paths and hashes are cut across lines, words are hyphenated at line ends,
every page repeats a header / footer and a page number, and the typesetting
adds ligatures (ﬁ), smart quotes and zero-width characters. clean_pages():

 1. normalises Unicode (NFKC: ligatures, full-width forms; smart quotes and
    dashes to ASCII; zero-width characters, soft hyphens and BOMs removed);
 2. removes page-number lines and header / footer lines repeated on most
    pages (top or bottom 3 lines of a page, digits ignored when comparing);
 3. rejoins indicators cut at a line break (URLs, paths, defanged forms,
    hashes split into two hex runs) and undoes hyphenation of ordinary words
    ("exfil-" + "tration"); a hyphen inside an indicator is kept
    ("update-" + "check[.]top" -> "update-check[.]top");
 4. normalises whitespace.
Defanged forms ([.], hxxp, (dot)) are left as they are: the NLP stage
refangs them. Nothing here is specific to a malware family.
"""
import math, re, unicodedata
from collections import Counter

from nlp.patterns import COMMAND_RE      # the NLP stage's command-line pattern

_QUOTES = {"‘": "'", "’": "'", "‚": "'", "‛": "'", "′": "'",
           "“": '"', "”": '"', "„": '"', "‟": '"', "″": '"',
           "«": '"', "»": '"', "–": "-", "—": "-", "−": "-",
           "‐": "-", "‑": "-", "•": "-", " ": " "}
_INVISIBLE = re.compile("[​‌‍⁠﻿­]")
_PAGE_NUMBER = re.compile(r"^\s*(?:page\s*)?\d{1,4}(?:\s*(?:/|of)\s*\d{1,4})?\s*$", re.I)
_HEX = re.compile(r"^[A-Fa-f0-9]+$")
_URLISH = re.compile(r"://|^\\\\|^[A-Za-z]:\\|^%\w+%\\|\[\.\]|\(dot\)|\[dot\]|^/[\w.-]+/", re.I)
# (a Unix path needs 2+ parts: "/quiet" is a command switch, "/tmp/x" a path)
_IOC_CHARS = re.compile(r"[./\\]|\[\.\]|\(dot\)|\[dot\]", re.I)
_TAIL_TOKEN = re.compile(r"^[\w.\-\[\]()/\\:%?&=#~@+]+$")

def normalise_unicode(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(_QUOTES.get(ch, ch) for ch in text)
    return _INVISIBLE.sub("", text)

def _key(line: str) -> str:
    return re.sub(r"\d+", "#", " ".join(line.lower().split()))

def strip_headers_footers(pages: list[list[str]]) -> list[list[str]]:
    """Drop page numbers, and lines in the top / bottom 3 of a page that
    repeat on at least 60% of the pages (2+ pages)."""
    n = len(pages)
    edge_counts = Counter()
    for lines in pages:
        body = [l for l in lines if l.strip()]
        edges = {_key(l) for l in body[:3] + body[-3:]}
        edge_counts.update(edges)
    need = max(2, math.ceil(0.6 * n))
    repeated = {k for k, c in edge_counts.items() if c >= need and k.strip()} if n >= 2 else set()
    out = []
    for lines in pages:
        body = [l for l in lines if l.strip()]
        edges = set(body[:3] + body[-3:])
        out.append([l for l in lines if not _PAGE_NUMBER.match(l)
                    and not (l in edges and _key(l) in repeated)])
    return out

_NEW_IOC = re.compile(r"^(?:h[tx]{2}ps?|ftp|fxp|tcp|udp)(?:\[?:|\[://)|^[A-Za-z]:\\|^%\w+%\\|^\\\\",
                      re.I)
_SWITCH_START = re.compile(r"^(?:[\"'&|]|/\w|-{1,2}\w)")

def _join(a: str, b: str) -> str | None:
    """a + b if the line break cuts one token (a + " " + b if it cuts a
    command line between two arguments), else None."""
    if not a or not b or a[-1].isspace() or b[0].isspace():
        return None
    last, first = a.split()[-1], b.split()[0]
    if _NEW_IOC.match(first):               # a list of URLs / paths, one per line
        return None
    # a command line wrapped between arguments: continue with a space
    if COMMAND_RE.match(a.lstrip()) and _SWITCH_START.match(first) and \
            last[-1] not in ".;!" and not re.match(r"^[A-Z][a-z]", first):
        return a + " " + b
    # a hash cut in two: the halves add up to an MD5 / SHA-1 / SHA-256
    if _HEX.match(last) and len(last) >= 8:
        head = re.match(r"[A-Fa-f0-9]+", first)
        if head and len(last) + len(head.group()) in (32, 40, 64) and \
                (len(head.group()) == len(first) or not first[len(head.group())].isalnum()):
            return a + b
    # a defanged dot cut in half: "evil[" + ".]com", "evil(" + "dot)com"
    if last.endswith(("[", "[.", "(", "(dot")) and \
            first.startswith((".]", "]", ".)", ")", "dot]", "dot)")):
        return a + b
    # a word hyphenated at the line end
    if re.search(r"[A-Za-z0-9]-$", last):          # not a "---" divider
        if _IOC_CHARS.search(last) or _IOC_CHARS.search(first) or not last[:-1].isalpha():
            return a + b                                  # keep the hyphen: an indicator
        if first[0].islower() and re.match(r"^[a-z]+", first):
            return a[:-1] + b                             # exfil- tration -> exfiltration
        return None
    # a URL / path / defanged host cut at the line end
    if _URLISH.search(last):
        if last[-1] in "/\\_=?&#[(" or last.endswith("[."):
            return a + b
        if first.startswith(("[.]", ".]", "(dot)", "[dot]", "/", "\\")):
            return a + b
        if last[-1] in ".,;:)!\"'":          # a sentence ended here
            return None
        if first[0] in "._?&=#])" or (_TAIL_TOKEN.match(first) and _IOC_CHARS.search(first)
                                       and not re.match(r"^[A-Z][a-z]+\W*$", first)):
            return a + b
    return None

def join_split_tokens(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        if out:
            joined = _join(out[-1].rstrip(), line.lstrip())
            if joined is not None:
                out[-1] = joined
                continue
        out.append(line)
    return out

def clean_pages(pages: list[str]) -> str:
    split = [normalise_unicode(p).replace("\r\n", "\n").replace("\r", "\n").split("\n")
             for p in pages]
    split = strip_headers_footers(split)
    lines = [l for page in split for l in page + [""]]     # a blank line between pages
    lines = join_split_tokens([l.rstrip() for l in lines])
    text = "\n".join(re.sub(r"[ \t\f\v]+", " ", l).strip() for l in lines)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"

def clean_text(text: str) -> str:
    """The same cleaning for one block of text (no page structure)."""
    return clean_pages([text])
