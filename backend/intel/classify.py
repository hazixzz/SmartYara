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
         "mutex", "ransom_note_text", "command_line", "api_name", "generic_text")
# kinds a threat-intel feed can be asked about
TI_KINDS = ("hash", "domain", "ip", "url", "file_name", "mutex")
# behavioural kinds: no IOC feed can confirm them
BEHAVIOURAL_KINDS = ("api_name", "command_line", "registry_key", "ransom_note_text",
                     "file_path", "generic_text", "email")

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

_HASH = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
_IP = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$")
_URL = re.compile(r"^(?:https?|hxxps?|ftp)://", re.I)
_EMAIL = re.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
_REGISTRY = re.compile(r"^(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|CC|U))(?:\\|$)|^(?:SOFTWARE|SYSTEM)\\", re.I)
_MUTEX = re.compile(r"^(?:Global|Local|Session\\\d+)\\\S+$", re.I)
_WIN_PATH = re.compile(r"^(?:[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\)")
_UNIX_PATH = re.compile(r"^/(?:[\w.-]+/)*[\w.-]+/?$")
_API = re.compile(r"^(?:Nt|Zw|Rtl)?[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+(?:A|W|Ex|ExA|ExW)?$")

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
    if _URL.match(v):
        return "url"
    if _IP.match(v):
        return "ip"
    if _REGISTRY.match(v):
        return "registry_key"
    if _MUTEX.match(v):
        return "mutex"
    if any(c in low for c in COMMON_COMMANDS) and (" " in v or "/" in v):
        return "command_line"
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

TIERS = ("strong", "medium", "weak")

def tier_for(value: str, kind: str, *, ti_verdict: str = "unknown", benign_hits: int = 0) -> tuple[str, str]:
    """(tier, reason). Policy:
    - weak: API names, common commands, generic text, common file names, and
      anything found in 2+ benign files
    - strong: IOCs a trusted feed ties to the rule's target family, mutexes,
      ransom-note phrases and distinctive file names/paths, all only if no
      benign file contains them
    - medium: other specific IOCs, paths and registry keys (at most 1 benign hit)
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
    if kind in ("hash", "domain", "ip", "url", "email", "registry_key", "mutex"):
        if ti_verdict == "malicious_unattributed":
            return "medium", "known malicious indicator (family not attributed)"
        return "medium", "specific indicator, not verified by threat intel"
    return "medium", "specific string"
