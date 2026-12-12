# NLP gold set (Phase 2D, Objective 1)

Hand-annotated indicators for evaluating the NLP stage
(`python eval/nlp_eval.py`). Text only; no malware.

| Gold file | Artifact | Kind |
|---|---|---|
| `credential_stealer_browser_log.json` | `eval/samples/credential_stealer_browser_log.txt` | synthetic log |
| `injection_runkey_report.json` | `eval/samples/injection_runkey_report.txt` | synthetic sandbox report |
| `keylogger_api_log.json` | `eval/samples/keylogger_api_log.txt` | synthetic API trace |
| `ransomware_note_encryption_log.json` | `eval/samples/ransomware_note_encryption_log.txt` | synthetic note + log |
| `rat_c2_beacon_log.json` | `eval/samples/rat_c2_beacon_log.txt` | synthetic proxy log |
| `ti_blog_loader_campaign.json` | `artifacts/ti_blog_loader_campaign.txt` | written for this set: threat-intel blog, defanged IOCs, benign mentions |
| `soc_ticket_triage_notes.json` | `artifacts/soc_ticket_triage_notes.txt` | written for this set: SOC ticket with false positives |
| `linux_botnet_advisory.json` | `artifacts/linux_botnet_advisory.txt` | written for this set: advisory with `(dot)` / `[.]` / `hxxp` forms |
| `private/LockBit.json` (git-ignored) | `eval/dataset/reports/LockBit.txt` (git-ignored) | the LockBit 2.0 triage report |

The LockBit report and its annotation contain the sample's hashes, so both
stay out of git (`.gitignore`); the evaluation uses them when present.
The three written excerpts use documentation IP ranges and invented names.

## Annotation policy

- **What counts:** every indicator an analyst would record: IPv4 / IPv6
  addresses, domains, URLs, onion addresses, e-mail addresses, MD5 / SHA-1 /
  SHA-256 hashes, file names, file paths (Windows, `%VAR%`, Unix), registry
  keys, mutexes, GUIDs, CVE IDs, ATT&CK technique IDs, Windows API names and
  command lines. Values are written **refanged** (`hxxp` → `http`, `[.]` → `.`).
- **Types:** `ip_address`, `ipv6`, `domain`, `url`, `onion`, `email`, `hash`,
  `file`, `file_path`, `registry_key`, `mutex`, `guid`, `cve`,
  `attack_technique`, `api_import`, `command`.
- **Implied items** (added by the scorer, not written in the files): the host
  of a URL or e-mail address (as `domain`, `ip_address` or `onion`) and the
  file name of a path whose last part has an extension (as `file`). They count
  for precision/recall but not for context accuracy.
- **Not indicators:** the report's own source link, version numbers, process
  IDs, timestamps, host names of the victim, PE section names, constants
  (`PAGE_EXECUTE_READWRITE`), callback names, victim IDs (a 32-hex decryption
  ID is not a hash), ssdeep hashes (out of scope), file names that appear
  only inside a URL.
- **Paths and keys with spaces** (`C:\Program Files\...`, `HKCU\Control
  Panel\...`) are annotated in full. A registry key is the key without the
  value name (`\(default)` is not part of it).
- **Context** (human judgement from the sentence and its section):
  `malicious` = created, run or contacted by the malware / attacker
  (dropped files, C2, persistence, APIs it calls, commands it runs);
  `benign` = the text says it is legitimate, benign, expected, whitelisted,
  signed, or a false positive; `unclear` = the text doesn't say (victim files
  the malware reads, system processes it injects into, system binaries such
  as `cmd.exe` it uses). CVE and ATT&CK IDs have no context label.
- **Families / actors:** the malware family and threat-actor names the text
  mentions (including names that are new, e.g. invented for the excerpt).

## Matching rules (eval/nlp_eval.py)

Values are compared refanged, case-insensitively, with sentence punctuation
and a trailing `\(default)` removed. Command lines match if equal or if one
contains the other and the shorter is at least 60% as long (extractors cut
at different points). Type must match.

Caveat for the report: the gold set was annotated by the developer, and the
pipeline was developed while these texts existed (no separate held-out set),
so the numbers are an upper-bound style estimate on a small set (9 texts).
