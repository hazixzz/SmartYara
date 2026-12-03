# RAG calibration (RAG_MIN_SCORE)

How the minimum retrieval score was chosen. Generated with
`python eval/calibrate_rag.py --top 5` on the 5 synthetic artifacts in
`eval/samples/`, against the full knowledge base (2,938 YARA-Forge core
rules, `nomic-embed-text` embeddings with `search_document:` /
`search_query:` prefixes).

**Score.** `final = 0.7 x cosine + 0.3 x overlap` (`RAG_OVERLAP_WEIGHT=0.3`).
`overlap` = shared distinctive terms / 3, capped at 1. The terms are indicator
values and their parts (domain, file name, registry key) and API names from the
artifact, found in a KB rule's strings, name, description or tags. Generic
terms (`http`, `exe`, `cmd.exe`, `CreateProcess`, `explorer.exe`,
`OpenProcess`, ...) are ignored.

**Relevance** was judged by hand from each rule's name, description and
strings: *relevant* = same behaviour or malware type, *partly* = related
tooling, *unrelated* = different behaviour.

## Top 5 per artifact


### credential_stealer_browser_log.txt

| # | Rule | Cosine | Overlap | Final | Shared terms | Relevant? |
|---|---|---|---|---|---|---|
| 1 | SEKOIA_Infostealer_Win_Irontiger_Chrome_Stealer | 0.726 | 0.33 | **0.608** | cryptunprotectdata | relevant (Chrome credential stealer) |
| 2 | SIGNATURE_BASE_MAL_DLL_Chrome_App_Bound_Encryption_Decryption_May25 | 0.745 | 0.00 | **0.521** | - | relevant (decrypts Chrome-protected credentials) |
| 3 | VOLEXITY_Apt_Malware_Any_Reloadext_Plugin | 0.729 | 0.00 | **0.511** | - | partly (malicious browser extension) |
| 4 | DITEKSHEN_INDICATOR_TOOL_EXP_Weblogic | 0.729 | 0.00 | **0.510** | - | unrelated (WebLogic exploit tool) |
| 5 | SEKOIA_Infostealer_Win_Xfiles | 0.728 | 0.00 | **0.509** | - | relevant (infostealer) |

### injection_runkey_report.txt

| # | Rule | Cosine | Overlap | Final | Shared terms | Relevant? |
|---|---|---|---|---|---|---|
| 1 | COD3NYM_SUSP_NET_Shellcode_Loader_Indicators_Jan24 | 0.699 | 0.67 | **0.690** | createremotethread, writeprocessmemory | relevant (shellcode loader/injector APIs) |
| 2 | DITEKSHEN_MALWARE_Win_Dlinjector02 | 0.685 | 0.67 | **0.680** | virtualallocex, writeprocessmemory | relevant (DLL injector) |
| 3 | SIGNATURE_BASE_EXPL_WSUS_Exploitation_Indicators_Oct25 | 0.730 | 0.00 | **0.511** | - | unrelated (WSUS exploitation) |
| 4 | SIGNATURE_BASE_APT_SAP_Netweaver_Exploitation_Activity_Apr25_1 | 0.730 | 0.00 | **0.511** | - | unrelated (SAP NetWeaver exploitation) |
| 5 | SIGNATURE_BASE_APT_SAP_Netweaver_Exploitation_Activity_Apr25_2 | 0.729 | 0.00 | **0.511** | - | unrelated (SAP NetWeaver exploitation) |

### keylogger_api_log.txt

| # | Rule | Cosine | Overlap | Final | Shared terms | Relevant? |
|---|---|---|---|---|---|---|
| 1 | DR4K0NIA_MAL_MSIL_NET_Typhonlogger_Jul23 | 0.690 | 0.33 | **0.583** | setwindowshookex | relevant (.NET keylogger/stealer) |
| 2 | DITEKSHEN_INDICATOR_TOOL_EXP_Weblogic | 0.726 | 0.00 | **0.508** | - | unrelated (WebLogic exploit tool) |
| 3 | DITEKSHEN_MALWARE_Win_Commonmagic | 0.723 | 0.00 | **0.506** | - | unrelated (APT framework, no keylogging strings) |
| 4 | SIGNATURE_BASE_SUSP_EXPL_Cleo_Exploitation_Log_Indicators_Dec24_1 | 0.722 | 0.00 | **0.505** | - | unrelated (Cleo exploitation logs) |
| 5 | SEKOIA_Apt_Kimsuky_Klogexe | 0.722 | 0.00 | **0.505** | - | relevant (Kimsuky keylogger) |

### ransomware_note_encryption_log.txt

| # | Rule | Cosine | Overlap | Final | Shared terms | Relevant? |
|---|---|---|---|---|---|---|
| 1 | DITEKSHEN_MALWARE_Win_Getcrypt | 0.732 | 0.67 | **0.712** | cryptencrypt, vssadmin.exe | relevant (ransomware) |
| 2 | SIGNATURE_BASE_APT_MAL_RANSOM_Vicesociety_Chily_Jan23_1 | 0.742 | 0.33 | **0.620** | vssadmin.exe | relevant (ransomware) |
| 3 | SEKOIA_Ransomware_Win_Agenda | 0.738 | 0.33 | **0.617** | vssadmin.exe | relevant (ransomware) |
| 4 | DITEKSHEN_MALWARE_Win_Arcrypt | 0.736 | 0.33 | **0.615** | vssadmin.exe | relevant (ransomware) |
| 5 | DITEKSHEN_MALWARE_Win_Medusalocker | 0.734 | 0.33 | **0.613** | vssadmin.exe | relevant (ransomware) |

### rat_c2_beacon_log.txt

| # | Rule | Cosine | Overlap | Final | Shared terms | Relevant? |
|---|---|---|---|---|---|---|
| 1 | DITEKSHEN_INDICATOR_RMM_Pulseway_Remotedesktop | 0.713 | 0.00 | **0.499** | - | partly (legitimate remote-management tool) |
| 2 | DITEKSHEN_INDICATOR_RMM_Pulseway_Pcmontasksrv | 0.713 | 0.00 | **0.499** | - | partly (legitimate remote-management tool) |
| 3 | DITEKSHEN_INDICATOR_TOOL_SCN_Nbtscan | 0.705 | 0.00 | **0.494** | - | unrelated (network scanner) |
| 4 | SIGNATURE_BASE_SUSP_Jdniexploit_Indicators_Dec21 | 0.699 | 0.00 | **0.490** | - | unrelated (Log4Shell/JNDI exploit) |
| 5 | DITEKSHEN_INDICATOR_TOOL_REM_Intelliadmin | 0.698 | 0.00 | **0.489** | - | partly (remote admin tool) |

## Threshold comparison (top 3 per artifact, as used in the app)

| RAG_MIN_SCORE | Rules used | Relevant | Partly | Unrelated | Precision | Artifacts with any example |
|---|---|---|---|---|---|---|
| 0.45 | 15 | 8 | 3 | 4 | 53% | 5/5 |
| 0.50 | 12 | 8 | 1 | 3 | 67% | 4/5 |
| 0.55 | 7 | 7 | 0 | 0 | 100% | 4/5 |
| 0.60 | 6 | 6 | 0 | 0 | 100% | 3/5 |
| 0.65 | 3 | 3 | 0 | 0 | 100% | 2/5 |

## Choice: RAG_MIN_SCORE = 0.55

- **Cosine alone does not separate good from bad matches.** Every top-5 rule
  has a cosine of 0.69-0.75, relevant or not. For example, a WebLogic exploit
  tool scores 0.729 against the credential-stealer log, more than the matching
  Chrome stealer (0.726).
- **A rule with no shared term can score at most about 0.7 x 0.75 = 0.53.**
  In that zone relevant rules (Chrome decryption DLL 0.521, Xfiles 0.509,
  Kimsuky keylogger 0.505) and unrelated ones (WebLogic 0.510, SAP NetWeaver
  0.511, Cleo 0.505) are mixed within 0.02 of each other, so no threshold
  inside it can tell them apart.
- **A rule sharing at least one distinctive term scores 0.58 or more**, and in
  this run all such rules are relevant.
- 0.55 sits between the two groups. In plain words, a knowledge-base rule is
  used only if it shares at least one distinctive indicator or API with the
  artifact **and** its text is reasonably similar (cosine of about 0.64 or more).
- Result at 0.55: **7 examples used, all relevant (100% precision)**, and no
  example for the RAT beacon log, where the knowledge base has nothing close
  (only remote-management tools and scanners). An unrelated example is worse
  than none, so this is the intended behaviour.
- Cost: some relevant rules with no shared term are not used (Chrome
  decryption DLL, Xfiles, Kimsuky keylogger). 0.50 would add 1 relevant
  rule but also 3 unrelated and 1 partly related ones (precision 67%).
  0.60 is still 100% precise but drops the keylogger's only relevant example
  (Typhonlogger, 0.583), so 0.55 keeps the most relevant examples with no
  unrelated ones.

## Changes made because of this calibration

- `cmd.exe`, `documents`, `tools`, `updater`, `explorer.exe`, `CreateProcess`,
  `CreateFile`, `OpenProcess` and other everyday APIs were added to the
  generic-term list. They had matched unrelated rules: `cmd.exe` a WebLogic
  exploit tool, `updater` an Android loader, `explorer.exe` the Simda backdoor
  for the injection sample.
- Default `RAG_MIN_SCORE` changed from 0.5 (cosine only) to 0.55 (hybrid score).

*Limitations:* 5 synthetic artifacts and one person's relevance judgement.
Re-run `eval/calibrate_rag.py` on real artifacts before relying on the exact
number.
