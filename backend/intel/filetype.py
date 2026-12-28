"""Which kind of file should a rule match, and the matching condition guard.

detect_target_type() looks at the rule's strings (and the artifact text for
hints such as "PE32 executable") and returns one of:
  windows_pe, linux_elf, script, document, ransom_note, memory, unknown
with a reason, and whether the artifact clearly has BOTH binary indicators
and ransom-note text (then two rules are generated: one per file type).
"""
import re

TARGET_TYPES = ("windows_pe", "linux_elf", "script", "document", "ransom_note", "memory",
                "unknown")
# how each type is named in messages (display only; the values above are stored)
TYPE_LABELS = {"windows_pe": "a Windows program", "linux_elf": "a Linux program",
               "script": "a script", "document": "a document",
               "ransom_note": "a ransom note", "memory": "a memory image",
               "unknown": "an unknown file type"}

def type_label(t) -> str:
    return TYPE_LABELS.get(t, str(t))

# condition guard per type: magic bytes and a size limit; scripts and notes
# have no magic bytes, so only a size limit
TYPE_GUARDS = {
    "windows_pe": "uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 "
                  "and filesize < 20MB",
    "linux_elf": "uint32(0) == 0x464C457F and filesize < 20MB",
    "script": "filesize < 1MB",
    "ransom_note": "filesize < 200KB",
    "document": "filesize < 20MB",
    "memory": "",
    "unknown": "",
}

_PE_TEXT = re.compile(r"\bPE32\+?\b|\bMS-DOS executable\b|\bportable executable\b|"
                      r"\.exe\b|\.dll\b", re.I)
# an explicit statement of the sample's type, e.g. "File type : PE32 executable"
_PE_STATED = re.compile(r"\b(?:file\s*type|type)\s*:?\s*PE32\+?|\bPE32\+? executable\b", re.I)
_WIN_COMMANDS = re.compile(r"\b(?:vssadmin|wmic|bcdedit|wevtutil|schtasks|reg(?:\.exe)? add|"
                           r"net(?:\.exe)? stop|icacls|taskkill|powershell|cmd(?:\.exe)?)\b", re.I)
_ELF_STATED = re.compile(r"\b(?:file\s*type|type)\s*:?\s*ELF\b|\bELF (?:32|64)-bit (?:LSB|MSB)\b",
                         re.I)
_ELF_TEXT = re.compile(r"\bELF (?:32|64)-bit\b|/vmfs/|\besxcli\b|\bvim-cmd\b|/etc/|/bin/sh|"
                       r"\.so\b|\blinux\b", re.I)
_ELF_STRING = re.compile(r"/vmfs/|/etc/|/bin/|/tmp/|/var/|esxcli|vim-cmd|\.so(?:\.\d+)?$", re.I)
_SCRIPT_STRING = re.compile(r"\$env:|Invoke-Expression|\bIEX\b|WScript\.Shell|CreateObject\(|"
                            r"<script|@echo off|FromBase64String|-EncodedCommand|"
                            r"Set-ItemProperty|New-Object\s", re.I)
_DOC_TEXT = re.compile(r"\b(?:Microsoft (?:Word|Excel)|OLE2|\.docm?\b|\.xlsm?\b|macro|VBA)\b", re.I)
_MEMORY_TEXT = re.compile(r"\b(?:memory dump|process dump|minidump|in-memory|fileless)\b", re.I)
_WIN_KINDS = ("api_name", "registry_key")

def detect_target_type(strings: list[dict], artifact_text: str = "") -> dict:
    """strings: [{"value", "kind"}]. Returns {"type", "reason", "split",
    "scores"}; split=True means: binary rule + separate ransom-note rule."""
    text = artifact_text or ""
    scores = {t: 0 for t in TARGET_TYPES}
    reasons = {t: [] for t in TARGET_TYPES}

    def score(t, n, why):
        scores[t] += n
        if why not in reasons[t]:
            reasons[t].append(why)

    pe_stated = bool(_PE_STATED.search(text))
    commands = 0
    for s in strings:
        v, k = str(s.get("value", "")), s.get("kind")
        if k in _WIN_KINDS:
            score("windows_pe", 2, "Windows API names / registry keys")
        if k in ("file_name", "file_path") and re.search(r"\.(exe|dll|sys|scr)$", v, re.I):
            score("windows_pe", 1, "Windows executable names")
        if k == "file_path" and re.match(r"^[A-Za-z]:\\|^%", v):
            score("windows_pe", 1, "Windows paths")
        if k == "command_line" and _WIN_COMMANDS.search(v) and commands < 3:
            commands += 1
            score("windows_pe", 1, "Windows commands run by the binary")
        if k == "file_name" and pe_stated:
            score("windows_pe", 1, "names of files the executable creates")
        if _ELF_STRING.search(v):
            score("linux_elf", 2, "Linux/ESXi paths or commands")
        if _SCRIPT_STRING.search(v):
            score("script", 2, "script code (PowerShell/VBS/JS/batch)")
        if k == "ransom_note_text":
            score("ransom_note", 2, "ransom-note text")
    if pe_stated:
        score("windows_pe", 2, "the artifact states the sample is a PE executable")
    elif _PE_TEXT.search(text):
        score("windows_pe", 1, "the artifact mentions Windows executables")
    if _ELF_STATED.search(text):
        score("linux_elf", 2, "the artifact states the sample is an ELF executable")
    elif _ELF_TEXT.search(text):
        score("linux_elf", 1, "the artifact describes a Linux/ESXi binary")
    if _DOC_TEXT.search(text):
        score("document", 1, "the artifact mentions an Office document/macro")
    if _MEMORY_TEXT.search(text):
        score("memory", 2, "the artifact describes process memory")

    binary = max(("windows_pe", "linux_elf"), key=lambda t: scores[t])
    note_strings = sum(1 for s in strings if s.get("kind") == "ransom_note_text"
                       or ".onion" in str(s.get("value", "")).lower()
                       or s.get("kind") == "email")
    split = scores[binary] >= 3 and scores["ransom_note"] >= 2 and note_strings >= 2

    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    best, best_score = ranked[0]
    if best_score < 2:
        return {"type": "unknown", "reason": "not enough evidence for a file type, so the "
                "rule has no magic-byte check", "split": False, "scores": scores}
    if best == "ransom_note" and scores[binary] >= 3:
        best = binary   # the binary is the main target; the note gets its own rule
    reason = f"{TYPE_LABELS.get(best, best)[0].upper()}{TYPE_LABELS.get(best, best)[1:]}: " \
        + "; ".join(reasons[best])
    if split:
        reason += f" (plus a separate ransom-note rule: {'; '.join(reasons['ransom_note'])})"
    return {"type": best, "reason": reason, "split": split, "scores": scores}

def guard_for(target_type: str) -> str:
    return TYPE_GUARDS.get(target_type, "")

def guard_in_condition(condition: str) -> str:
    """The target type a condition's magic-byte check implies (for analysing
    edited rules)."""
    c = re.sub(r"\s+", " ", condition or "")
    if re.search(r"uint16\s*\(\s*0\s*\)\s*==\s*0x5A4D", c, re.I):
        return "windows_pe"
    if re.search(r"uint32\s*\(\s*0\s*\)\s*==\s*0x464C457F", c, re.I):
        return "linux_elf"
    return "unknown"
