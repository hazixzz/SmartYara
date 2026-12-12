"""Indicator patterns shared by the regex extractor and the spaCy pipeline,
and refanging of defanged indicators.

The registry-key pattern lives here (main.py imports it); hashes, mutexes
and file names reuse intel/candidates.py; validity checks reuse
intel/classify.py. The defang-aware patterns accept a "dot" written as
".", "[.]", "(.)", "{.}", "[dot]" or "(dot)", schemes written "hxxp" /
"hXXps" / "fxp" and separators "[:]" / "[://]", and refang() turns a match
back into the real value. Nothing here is specific to a malware family.
"""
import ipaddress
import re

from intel.candidates import _FILE, _HASH, _MUTEX
from intel.classify import (FILE_EXTENSIONS, classify_string, is_code_name, is_valid_windows_path,
                            is_version_number)

# ── registry keys (moved from main.py) ───────────────────────────────────────
# full root name or short form (HKLM\ etc.), then the path up to whitespace, a
# quote or <>. Short forms need the backslash so "HKU" alone isn't a key.
REGISTRY_KEY_RE = re.compile(
    r'\b(?:HKEY_[A-Z_]+(?:\\[^\s"\'<>]*)?'
    r'|HK(?:LM|CU|CR|CC|U)\\[^\s"\'<>]*)',
    re.I)

def find_registry_keys(text: str) -> list[str]:
    # drop sentence punctuation that the path pattern swallows ("...\Run.")
    return [m.group().rstrip('.,;:)') for m in REGISTRY_KEY_RE.finditer(text)]

# ── defanging ────────────────────────────────────────────────────────────────
_BRACKET_DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})"
DOT = rf"(?:\s?{_BRACKET_DOT}\s?|\.)"            # a dot, plain or defanged
_SCHEME_SEP = r"(?:://|\[://\]|\[:\]//|:\[//\])"

_REFANG = [
    (re.compile(r"\bh[xX]{2}p(s?)(?=\[?:)", re.I), r"http\1"),
    (re.compile(r"\bfxp(?=\[?:)", re.I), "ftp"),
    (re.compile(r"\[://\]|\[:\]//|:\[//\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(rf"\s?{_BRACKET_DOT}\s?", re.I), "."),
    (re.compile(r"\[@\]|\(at\)|\[at\]", re.I), "@"),
]

def refang(value: str) -> str:
    """hxxp://evil[.]com -> http://evil.com; 1[.]2[.]3[.]4 -> 1.2.3.4."""
    for pattern, repl in _REFANG:
        value = pattern.sub(repl, value)
    return value

def is_defanged(value: str) -> bool:
    return refang(value) != value

# ── indicator patterns ───────────────────────────────────────────────────────
# common TLDs; extensions that are mostly file types (.zip, .sh, .py, .pl,
# .so, .bin) are left out so file names aren't read as domains
TLDS = sorted("""com net org info biz io co me xyz top cc ru cn su pw tk ml ga cf gq de uk fr nl
it es br in jp kr ir kp ua by kz tr vn id th us ca au eu online site club live shop store tech
space website fun icu vip buzz link click app dev cloud host network pro mobi name asia today
work world life news email digital agency solutions services ws mx ar cl za ng pk bd sg hk tw my
ph ro cz hu gr pt se no fi dk ch at be ie il sa ae eg ly lol win bid loan download stream
ninja rocks gdn men date racing review party trade science""".split(), key=len, reverse=True)
_TLD = "(?:" + "|".join(TLDS) + ")"

IPV4_RE = re.compile(rf"(?<![\w.\]])\d{{1,3}}(?:{DOT}\d{{1,3}}){{3}}(?![\w]|{DOT}\d)", re.I)
# candidates only (hex digits and 2+ colons); ipaddress decides
IPV6_RE = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{3,39}(?![\w:])")
URL_RE = re.compile(rf"\b(?:h[tx]{{2}}ps?|ftp|fxp){_SCHEME_SEP}[^\s\"'<>`]+", re.I)
# not right after "]" / ")" / "}": the tail of a defanged host ("x(dot)evil[.]su")
DOMAIN_RE = re.compile(rf"(?<![\w@.\-/\\\])}}])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?{DOT})+"
                       rf"{_TLD}(?![\w-]|{DOT}\w)", re.I)
ONION_RE = re.compile(rf"\b[a-z2-7]{{16,56}}{DOT}onion\b", re.I)
EMAIL_RE = re.compile(rf"\b[\w.+-]+(?:@|\[@\]|\(at\)|\[at\])[\w-]+(?:{DOT}[\w-]+)*{DOT}[a-z]{{2,24}}\b",
                      re.I)
GUID_RE = re.compile(r"\{?\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                     r"[0-9A-Fa-f]{12}\b\}?")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
TECHNIQUE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
WIN_PATH_RE = re.compile(r"(?<![\w\\])(?:[A-Za-z]:\\|%[A-Za-z_]+%\\)[^\s\"'<>`|]+")
UNIX_PATH_RE = re.compile(r"(?<![\w/:.\\])/(?:tmp|etc|var|usr|home|bin|sbin|opt|dev|root|lib|lib64|"
                          r"proc|run|boot|mnt|srv)(?:/[^\s\"'<>()`|]+)+")
# a mutex named after the word "mutex" ("creates mutex 'Abc123'"), plus
# Global\ / Local\ names (intel/candidates.py)
MUTEX_NAMED_RE = re.compile(r"\bmutex(?:es)?(?:\s+(?:name|named|called|object))?\s*[:=]?\s*"
                            r"[\"'`]([^\"'`\r\n]{3,80})[\"'`]", re.I)
MUTEX_RE = _MUTEX
HASH_RE = _HASH
FILE_RE = _FILE
# a command line: a known admin/abuse program followed by arguments, to the
# end of the line or a closing quote / backtick (checked with classify_string)
_CMD_PROGRAMS = (r"cmd(?:\.exe)?\s+/[ckCK]|powershell(?:\.exe)?\s+-|pwsh(?:\.exe)?\s+-|"
                 r"vssadmin(?:\.exe)?\s+\w|wmic(?:\.exe)?\s+\w|bcdedit(?:\.exe)?\s+/|"
                 r"schtasks(?:\.exe)?\s+/|reg(?:\.exe)?\s+(?:add|delete|query)\b|"
                 r"rundll32(?:\.exe)?\s+\S|regsvr32(?:\.exe)?\s+\S|mshta(?:\.exe)?\s+\S|"
                 r"wevtutil(?:\.exe)?\s+\w|certutil(?:\.exe)?\s+-|bitsadmin(?:\.exe)?\s+/|"
                 r"net\s+(?:stop|user|use|localgroup)\b|sc\s+(?:stop|config|create|delete)\b|"
                 r"icacls\s+\S|takeown\s+/|taskkill\s+/|attrib\s+[+-]|esxcli\s+\w|"
                 r"vim-cmd\s+\w|chmod\s+[+0-7]|nohup\s+\S|curl\s+-|wget\s+\S")
COMMAND_RE = re.compile(rf"(?<![\w/\\.-])(?:{_CMD_PROGRAMS})[^\r\n`]*", re.I)

# Windows API names (single tokens, used by the spaCy EntityRuler): a verb
# prefix, CamelCase, optional A/W/Ex suffix
API_TOKEN_RE = (r"^(?=[A-Za-z0-9]{6,60}$)(?=(?:[^A-Z]*[A-Z]){2})(?:Nt|Zw|Rtl)?"
                r"(?:Create|Open|Read|Write|Virtual|Reg|Internet|Http|WinHttp|Load|Get|Set|"
                r"Crypt|Shell|URLDownload|Adjust|Lookup|Find|Enum|Map|Query|Terminate|Delete|"
                r"Copy|Move|Send|Recv|Connect|WSA|Is|Process32|Module32|Thread32|Resume|"
                r"Suspend|Queue|Allocate|Protect|Unmap|Duplicate|Impersonate|Logon|Start|"
                r"Control|Wait|Exit|Win|Inet|Free|Heap|Add|Remove|Mount|Check|Output|"
                r"Cert|Bcrypt|BCrypt|Encrypt|Decrypt|Hide|Disable|Ldr|Debug|Show)"
                r"[A-Z][A-Za-z0-9]*$")

_TRAILING = ".,;:)]}'\"!?>"

def _trim(value: str) -> str:
    """Strip sentence punctuation; keep a ) ] } or quote that closes a pair."""
    while value and value[-1] in _TRAILING:
        if value[-1] in ")]}" and value.count({")": "(", "]": "[", "}": "{"}[value[-1]]) >= \
                value.count(value[-1]):
            break
        if value[-1] in "\"'" and value.count(value[-1]) % 2 == 0:
            break
        value = value[:-1]
    return value

def _valid_ip(v: str) -> bool:
    try:
        ipaddress.IPv4Address(v)
    except ValueError:
        return False
    return not is_version_number(v)

def _valid_domain(v: str) -> bool:
    if is_code_name(v) or v.replace(".", "").isdigit():
        return False
    ext = v.rsplit(".", 1)[-1].lower()
    return not (ext in FILE_EXTENSIONS and ext != "com")

def find_iocs(text: str) -> list[dict]:
    """Every IOC-like match in text: [{"type", "value" (refanged), "start",
    "end", "defanged"}]. Overlaps are allowed (a URL and its domain)."""
    out = []

    def add(itype, start, end, value=None, raw=None):
        raw = raw if raw is not None else text[start:end]
        raw = _trim(raw)
        if not raw:
            return
        end = start + len(raw)
        value = refang(raw) if value is None else value
        out.append({"type": itype, "value": value, "start": start, "end": end,
                    "defanged": value != raw})

    for m in URL_RE.finditer(text):
        add("url", m.start(), m.end())
    for m in ONION_RE.finditer(text):
        add("onion", m.start(), m.end())
    for m in EMAIL_RE.finditer(text):
        add("email", m.start(), m.end())
    for m in IPV4_RE.finditer(text):
        v = refang(_trim(m.group()))
        if _valid_ip(v):
            add("ip_address", m.start(), m.end())
    for m in IPV6_RE.finditer(text):
        try:
            ipaddress.IPv6Address(m.group())
        except ValueError:
            continue
        add("ipv6", m.start(), m.end())
    for m in DOMAIN_RE.finditer(text):
        v = refang(_trim(m.group()))
        if v.lower().endswith(".onion") or not _valid_domain(v):
            continue
        add("domain", m.start(), m.end())
    for m in HASH_RE.finditer(text):
        add("hash", m.start(), m.end())
    for m in GUID_RE.finditer(text):
        add("guid", m.start(), m.end())
    for m in CVE_RE.finditer(text):
        add("cve", m.start(), m.end(), value=m.group().upper())
    for m in TECHNIQUE_RE.finditer(text):
        add("attack_technique", m.start(), m.end())
    for m in REGISTRY_KEY_RE.finditer(text):
        add("registry_key", m.start(), m.end(), raw=m.group().rstrip('.,;:)'))
    for m in WIN_PATH_RE.finditer(text):
        v = _trim(m.group())
        if is_valid_windows_path(v) and v.count("\\") >= 1:
            add("file_path", m.start(), m.end(), value=v, raw=v)
    for m in UNIX_PATH_RE.finditer(text):
        add("file_path", m.start(), m.end(), value=_trim(m.group()))
    for m in MUTEX_RE.finditer(text):
        add("mutex", m.start(), m.end(), value=_trim(m.group()))
    for m in MUTEX_NAMED_RE.finditer(text):
        add("mutex", m.start(1), m.end(1), value=m.group(1), raw=m.group(1))
    for m in FILE_RE.finditer(text):
        name, ext = m.group(1), m.group(2).lower()
        if ext not in FILE_EXTENSIONS or re.fullmatch(r"[\d.]+", name):
            continue
        if ext == "com" or (ext in TLDS and "." in name.rsplit(".", 1)[0]):
            continue                          # evil.com / x.y.ru: a domain, not a file
        add("file", m.start(1), m.end(1), value=_trim(name), raw=name)
    for m in COMMAND_RE.finditer(text):
        v = _trim(m.group().strip())
        if len(v) >= 8 and classify_string(v) == "command_line":
            add("command", m.start(), m.start() + len(v), value=refang(v), raw=v)
    # parts that are indicators too: a URL's or e-mail's host, a path's file name
    for ioc in list(out):
        derived = None
        if ioc["type"] in ("url", "email"):
            host = re.split(r"[/:?#]", ioc["value"].split("://", 1)[-1].split("@")[-1])[0]
            if host.lower().endswith(".onion"):
                derived = ("onion", host)
            elif _valid_ip(host):
                derived = ("ip_address", host)
            elif re.fullmatch(rf"(?:[a-z0-9-]+\.)+{_TLD}", host, re.I) and _valid_domain(host):
                derived = ("domain", host)
        elif ioc["type"] == "file_path":
            name = re.split(r"[\\/]", ioc["value"])[-1]
            if "." in name and name.rsplit(".", 1)[1].lower() in FILE_EXTENSIONS:
                derived = ("file", name)
        if derived:
            out.append({"type": derived[0], "value": derived[1], "start": ioc["start"],
                        "end": ioc["end"], "defanged": ioc["defanged"], "derived": True})
    return out
