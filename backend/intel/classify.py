"""What kind of thing is a rule string, and how strong is it?

classify_string() sorts a string into one kind:
  hash, domain, ip, url, email, file_name, file_path, registry_key, mutex,
  ransom_note_text, command_line, api_name, generic_text
(email is an extra kind: contact addresses in ransom notes and exfiltration
logs are IOCs but none of the threat-intel feeds can look them up.)

tier_for() rates a classified string as strong / medium / weak (see the
policy in its docstring). Both are pure functions with no I/O.
"""
import re

KINDS = ("hash", "domain", "ip", "url", "email", "file_name", "file_path", "registry_key",
         "mutex", "guid", "file_extension", "ransom_note_text", "command_line", "api_name",
         "generic_text")
# kinds a threat-intel feed can be asked about
TI_KINDS = ("hash", "domain", "ip", "url", "file_name", "mutex")
# behavioural kinds: no IOC feed can confirm them
BEHAVIOURAL_KINDS = ("api_name", "command_line", "registry_key", "ransom_note_text",
                     "file_path", "generic_text", "email", "guid", "file_extension")
# kinds where a case-insensitive match is right: Windows and DNS ignore case
NOCASE_KINDS = ("domain", "url", "email", "file_name", "file_path", "registry_key",
                "file_extension")

FILE_EXTENSIONS = {
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "wsf", "hta", "lnk", "msi", "jar", "txt", "html", "htm", "log", "tmp", "dat", "bin", "db",
    "ico", "bmp", "jpg", "png", "zip", "rar", "7z", "doc", "docx", "docm", "xls", "xlsx",
    "xlsm", "pdf", "rtf", "ini", "cfg", "conf", "json", "xml", "key", "enc", "so", "sh", "elf",
    "py", "pl", "dmp", "seco", "wallet",
}
# file names every Windows/Linux machine has: never strong evidence
COMMON_FILE_NAMES = {
    "svchost.exe", "cmd.exe", "explorer.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe",
    "powershell.exe", "wscript.exe", "cscript.exe", "conhost.exe", "taskhost.exe",
    "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe", "notepad.exe", "vssadmin.exe",
    "wmic.exe", "bcdedit.exe", "werfault.exe", "vssvc.exe", "kernel32.dll", "ntdll.dll",
    "user32.dll", "advapi32.dll", "readme.txt", "index.html", "desktop.ini", "hosts",
    "sh", "bash", "passwd", "shadow",
}
# file names any program could use (payload.bin, update.exe, config.ini): the
# stem before the first dot, without trailing digits. Never strong evidence.
GENERIC_FILE_STEMS = {
    "payload", "update", "updater", "updates", "setup", "install", "installer", "data",
    "config", "conf", "cfg", "settings", "temp", "tmp", "test", "file", "files", "sample",
    "malware", "loader", "client", "server", "main", "app", "application", "run", "start",
    "launcher", "readme", "document", "documents", "doc", "invoice", "output", "out", "log",
    "logs", "backup", "service", "svc", "agent", "helper", "download", "downloader", "cache",
    "result", "results", "report", "stub", "bot", "core", "module", "plugin", "lib",
    "library", "dropper", "debug", "new", "default", "index", "info", "script", "system",
    "program", "patch", "tool", "tools", "x86", "x64", "win", "windows", "image", "photo",
    "archive", "package", "bin", "dump", "upload", "uploads", "passwords", "cookies",
    "wallets", "keys", "key", "secret", "token", "tokens",
}
# commands that legitimate admin scripts use too
COMMON_COMMANDS = ("vssadmin", "wmic", "bcdedit", "cmd.exe", "cmd /c", "powershell",
                   "schtasks", "reg add", "reg delete", "net user", "net stop", "net use",
                   "icacls", "takeown", "taskkill", "whoami", "rundll32", "regsvr32", "mshta",
                   "wevtutil", "sc stop", "sc config", "attrib", "timeout ", "del ", "esxcli",
                   "vim-cmd", "chmod", "nohup", "curl ", "wget ")
NOTE_WORDS = ("your files", "encrypted", "decrypt", "bitcoin", "btc", "ransom", "tor browser",
              "restore", "personal id", "decryption id", "has been stolen", "data leak",
              "pay ", "payment", "recover your", "contact us", "do not rename",
              "third-party", "private key", "monero", ".onion")

_TRAILING_PUNCT = ".,;:)]}'\"!?>"

def trim_sentence_punct(value: str) -> str:
    """Strip sentence punctuation after a value ("Global\\Mutex_1." ->
    "Global\\Mutex_1"); keep a ) ] } or quote that closes a pair inside the
    value ("{GUID}", "C:\\Program Files (x86)"). Used by the NLP stage
    (nlp/patterns.py) and the candidate strings (intel/candidates.py)."""
    while value and value[-1] in _TRAILING_PUNCT:
        if value[-1] in ")]}" and value.count({")": "(", "]": "[", "}": "{"}[value[-1]]) >= \
                value.count(value[-1]):
            break
        if value[-1] in "\"'" and value.count(value[-1]) % 2 == 0:
            break
        value = value[:-1]
    return value

_HASH = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
_GUID = re.compile(r"^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                   r"[0-9A-Fa-f]{12}\}?$")
_FILE_EXT = re.compile(r"^\.[A-Za-z0-9_-]{2,15}$")
_IP = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$")
_URL = re.compile(r"^(?:https?|hxxps?|ftp)://", re.I)
_EMAIL = re.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
_REGISTRY = re.compile(r"^(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|CC|U))(?:\\|$)|^(?:SOFTWARE|SYSTEM)\\", re.I)
_MUTEX = re.compile(r"^(?:Global|Local|Session\\\d+)\\\S+$", re.I)
_WIN_PATH = re.compile(r"^(?:[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\)")
_UNIX_PATH = re.compile(r"^/(?:[\w.-]+/)*[\w.-]+/?$")
_API = re.compile(r"^(?:Nt|Zw|Rtl)?[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+(?:A|W|Ex|ExA|ExW)?$")

# dotted code names (.NET / Java namespaces and types such as
# System.Drawing.Bitmap): the last part is a Capitalised word, which a DNS
# top-level domain written in a binary never is
_CODE_NAME = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
_CAPITALISED = re.compile(r"^[A-Z][A-Za-z0-9_]*[a-z][A-Za-z0-9_]*$")

def is_code_name(value: str) -> bool:
    v = (value or "").strip()
    return bool(_CODE_NAME.match(v)) and bool(_CAPITALISED.match(v.rsplit(".", 1)[-1]))

def is_version_number(value: str) -> bool:
    """4.0.0.0, 16.10.0.0, 0.9.1.2: four numbers that look like an IP but are
    a version (assembly/file versions end in .0, a host address doesn't;
    no host address starts with 0 or has a part above 255)."""
    v = (value or "").strip().split(":")[0]
    parts = v.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return False
    nums = [int(p) for p in parts]
    return nums[-1] == 0 or nums[0] == 0 or any(n > 255 for n in nums) or \
        any(len(p) > 1 and p.startswith("0") for p in parts)

_PATH_FORBIDDEN = re.compile(r'[:|<>"?*]')

def is_valid_windows_path(value: str) -> bool:
    """After the drive / %VAR% / UNC prefix a Windows path can't contain
    : | < > " ? * and needs at least one name with 2+ letters or digits."""
    v = (value or "").strip()
    if v.startswith("\\\\?\\"):
        v = v[4:]
    body = re.sub(r"^(?:[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\)", "", v)
    return not _PATH_FORBIDDEN.search(body) and bool(re.search(r"[A-Za-z0-9]{2,}", body))

_TLD_EXTENSIONS = {"com", "zip", "sh", "py", "pl", "so", "bin", "cfg"}
_DOS_COM_NAMES = {"command.com", "win.com", "mode.com", "more.com", "chcp.com",
                  "format.com", "tree.com", "diskcopy.com", "edit.com"}

def _extension(value: str) -> str:
    base = re.split(r"[\\/]", value)[-1]
    return base.rsplit(".", 1)[1].lower() if "." in base else ""

def classify_string(value: str) -> str:
    v = (value or "").strip().strip('"')
    low = v.lower()
    if not v:
        return "generic_text"
    if _HASH.match(v):
        return "hash"
    if _GUID.match(v):
        return "guid"
    if _FILE_EXT.match(v):
        return "file_extension"
    if _URL.match(v):
        return "url"
    if _IP.match(v):
        return "generic_text" if is_version_number(v) else "ip"
    if is_code_name(v):
        return "generic_text"
    if _REGISTRY.match(v):
        return "registry_key"
    if _MUTEX.match(v):
        return "mutex"
    if any(c in low for c in COMMON_COMMANDS) and (" " in v or "/" in v):
        return "command_line"
    if _WIN_PATH.match(v) and not is_valid_windows_path(v):
        return "generic_text"      # e.g. X:\:`:d:h:l:|: byte tables in a binary
    if _WIN_PATH.match(v) or (_UNIX_PATH.match(v) and v.count("/") >= 2):
        return "file_path"
    if _EMAIL.match(v):
        return "email"
    if " " not in v and "\\" not in v and "/" not in v and "." in v:
        ext = _extension(v)
        # extensions that are also top-level domains: example.com, cdn.evil.zip
        if ext in _TLD_EXTENSIONS and _DOMAIN.match(v) and low not in _DOS_COM_NAMES and (
                ext == "com" or v.count(".") >= 2):
            return "domain"
        if ext in FILE_EXTENSIONS:
            return "file_name"
        if _DOMAIN.match(v):
            return "domain"
    if _API.match(v) and len(v) >= 6:
        return "api_name"
    if " " in v and len(v) >= 15 and any(w in low for w in NOTE_WORDS):
        return "ransom_note_text"
    return "generic_text"

def is_note_string(value: str, kind: str) -> bool:
    """Strings that belong in a ransom-note rule (they are in the note body)."""
    low = (value or "").lower()
    return kind in ("ransom_note_text", "email") or ".onion" in low

def base_name(value: str) -> str:
    return re.split(r"[\\/]", value or "")[-1]

def is_generic_file_name(value: str) -> bool:
    """payload.bin, update.exe, setup2.exe, config.ini, a.exe: names any
    program could use (GENERIC_FILE_STEMS)."""
    base = base_name(value).lower()
    stem = re.sub(r"[\d_-]+$", "", base.split(".")[0])
    return len(stem) <= 2 or stem in GENERIC_FILE_STEMS

_TIMESTAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|\b\d{2}:\d{2}:\d{2}\b")
_PID = re.compile(r"\bpid\s*[:=]?\s*\d+|\[\d{3,6}\]|\(pid \d+\)", re.I)
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{32,}")
_TEMP_NAME = re.compile(r"^[0-9A-Fa-f]{1,8}\.tmp(?:\.\w+)?$", re.I)

# sites that host analysis reports: a link to them is the analyst's source,
# not something inside the malware
REPORT_SERVICE_DOMAINS = ("tria.ge", "virustotal.com", "any.run", "hybrid-analysis.com",
                          "joesandbox.com", "abuse.ch", "otx.alienvault.com", "malpedia",
                          "mitre.org", "intezer.com", "vmray.com", "filescan.io",
                          "unpac.me", "malshare.com", "app.any.run")

def is_report_link(value: str) -> bool:
    host = re.sub(r"^[a-z]+://", "", (value or "").lower()).split("/")[0].split(":")[0]
    return any(host == d or host.endswith("." + d) or d in host
               for d in REPORT_SERVICE_DOMAINS)

def is_private_ip(value: str) -> bool:
    """RFC 1918, loopback and link-local: the victim's or the lab's own address."""
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}", value or "")
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    return a in (10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) \
        or (a == 169 and b == 254)

_HASH_IN_TEXT = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
_HEX_STEM = re.compile(r"^([0-9A-Fa-f]{6,})(?:\.[A-Za-z0-9]{1,5})?$")

def hash_derived_name(value: str, artifact_text: str) -> bool:
    """A file name made from the start of one of the artifact's hashes
    (e.g. "FE5127.ico" for MD5 FE51279A...): it changes with every sample."""
    m = _HEX_STEM.match(base_name(value or ""))
    if not m or not artifact_text:
        return False
    stem = m.group(1).lower()
    return any(h.lower().startswith(stem) for h in _HASH_IN_TEXT.findall(artifact_text))

def brittle_reason(value: str, kind: str, max_len: int = 80,
                   artifact_text: str = "") -> str | None:
    """Why a string would break on the next sample (or isn't part of the
    malware at all), or None. URLs, registry keys and paths may be long;
    file names are checked for sandbox artefacts."""
    if kind in ("url", "domain") and is_report_link(value):
        return "a link to the analysis report, not part of the malware"
    if kind in ("file_name", "file_path"):
        base = base_name(value)
        if _HEX_RUN.search(base):
            return "a sandbox file name containing a hash; the real file is named differently"
        if _TEMP_NAME.match(base):
            return "a random temporary file name (changes on every run)"
        if hash_derived_name(value, artifact_text):
            return "a file name made from the sample's hash (changes with every sample)"
    if kind in ("url", "registry_key", "file_path"):
        return None
    if _TIMESTAMP.search(value):
        return "a log line with a timestamp"
    if _PID.search(value):
        return "a log line with a process ID"
    if len(value) > max_len:
        return f"longer than {max_len} characters (a whole line, not a stable string)"
    return None

_USER_PROFILE = re.compile(r"^[A-Za-z]:\\Users\\(?!Public\\)[^\\]+\\", re.I)

def shorten_user_path(value: str) -> str | None:
    """C:\\Users\\Admin\\Desktop\\x.hta -> x.hta: the user name and folders are
    the sandbox's, not the malware's. None if the path isn't user-specific."""
    if _USER_PROFILE.match(value or ""):
        base = base_name(value)
        return base if len(base) >= 4 else None
    return None

def context_kind(value: str, kind: str, artifact_text: str) -> str:
    """A GUID or generic string the artifact says is a mutex is a mutex."""
    if kind not in ("guid", "generic_text") or not artifact_text:
        return kind
    for line in artifact_text.splitlines():
        if value in line and re.search(r"\bmutex|\bmutant\b", line, re.I):
            return "mutex"
    return kind

TIERS = ("strong", "medium", "weak")

def tier_for(value: str, kind: str, *, ti_verdict: str = "unknown", benign_hits: int = 0) -> tuple[str, str]:
    """(tier, reason). Policy:
    - weak: API names, common commands, generic text, common system file
      names, common file extensions, and anything found in 2+ benign files
      (or 1, for a generic file name)
    - strong: IOCs a trusted feed ties to the rule's target family, mutexes,
      ransom-note phrases and distinctive file names/paths, all only if no
      benign file contains them. Generic file names are never strong.
    - medium: other specific IOCs, GUIDs, paths, registry keys and unusual
      file extensions (at most 1 benign hit)
    """
    low = (value or "").lower()
    if benign_hits >= 2:
        return "weak", f"found in {benign_hits} clean files"
    if ti_verdict == "known_benign":
        return "weak", "threat intel lists it as a well-known legitimate indicator"
    if kind in ("api_name", "command_line", "generic_text"):
        return "weak", {"api_name": "Windows API names are used by legitimate software",
                        "command_line": "admin commands also appear in legitimate scripts",
                        "generic_text": "generic text"}[kind]
    if kind in ("file_name", "file_path"):
        base = re.split(r"[\\/]", low)[-1]
        if base in COMMON_FILE_NAMES:
            return "weak", f"{base} is a common system file name"
        if is_generic_file_name(value):
            if benign_hits:
                return "weak", f"generic file name {base} also found in a clean file"
            return "medium", f"generic file name {base}: any program could use it"
    if kind == "ip" and is_private_ip(value):
        return "weak", "private/local IP address (the victim's or the lab's network)"
    if kind == "file_extension":
        if low.lstrip(".") in FILE_EXTENSIONS:
            return "weak", f"{low} is a common file extension"
        if benign_hits:
            return "weak", f"{low} also found in a clean file"
        return "medium", "unusual file extension (e.g. added to encrypted files)"
    capped = benign_hits == 1   # one clean file contains it: at most medium
    if ti_verdict == "verified_family" and not capped:
        return "strong", "threat intel links it to the target family"
    if kind == "mutex" and not capped:
        return "strong", "mutex names are specific to a malware family"
    if kind == "ransom_note_text" and not capped:
        if len(value) >= 20:
            return "strong", "distinctive ransom-note phrase"
        return "medium", "short ransom-note phrase"
    if kind in ("file_name", "file_path") and not capped:
        base = re.split(r"[\\/]", value)[-1]
        if len(base) >= 8:
            return "strong", "distinctive file name not found in clean files"
        return "medium", "short file name"
    if ti_verdict == "verified_other_family":
        return "medium", "threat intel links it to a DIFFERENT family"
    if capped:
        return "medium", "found in 1 clean file"
    if kind == "guid":
        return "medium", "GUID (e.g. a CLSID or Run-key name) not found in clean files"
    if kind in ("hash", "domain", "ip", "url", "email", "registry_key", "mutex"):
        if ti_verdict == "malicious_unattributed":
            return "medium", "known malicious indicator (family not attributed)"
        return "medium", "specific indicator, not verified by threat intel"
    return "medium", "specific string"
