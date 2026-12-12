"""The regex indicator extractor (moved unchanged from main.py, where it was
the fallback). NLP_MODE=regex uses it alone; the default mode merges its
results with the spaCy pipeline's and never drops any of them."""
import re

from nlp.patterns import find_registry_keys

PATTERNS = [
    ("ip_address",   r'\b\d{1,3}(?:\.\d{1,3}){3}\b'),
    ("domain",       r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|ru|cn|io|cc|top|xyz)\b'),
    ("url",          r'https?://[^\s"\'<>]+'),
    ("file_path",    r'[A-Za-z]:\\[^\s"\'<>]+'),
    ("api_import",   r'\b(?:CreateProcess|WriteFile|RegSetValue|VirtualAlloc|'
                     r'InternetOpen|LoadLibrary|GetProcAddress|ShellExecute|'
                     r'WinExec|URLDownloadToFile)\b'),
    ("file",         r'\b\w+\.(?:exe|dll|sys|bat|ps1|vbs|tmp)\b'),
]

def extract(text: str) -> list[dict]:
    """[{"type", "value"}], de-duplicated, in pattern order."""
    indicators = []
    for itype, pattern in PATTERNS:
        for m in re.finditer(pattern, text):
            indicators.append({"type": itype, "value": m.group()})
    for key in find_registry_keys(text):
        indicators.append({"type": "registry_key", "value": key})
    seen = set()
    unique = []
    for ind in indicators:
        key = (ind["type"], ind["value"])
        if key not in seen:
            seen.add(key)
            unique.append(ind)
    return unique
