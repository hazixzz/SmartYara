# NLP stage evaluation (Phase 2D, Objective 1)

Gold set: 9 artifacts (1 private), 216 annotated indicators (incl. implied hosts / file names). Policy and matching rules: `eval/nlp_gold/README.md`.

Methods: **regex** = the regex extractor alone (NLP_MODE=regex, the old behaviour); **spaCy** = the local spaCy pipeline alone; **merged** = NLP_MODE=spacy (default), spaCy merged with regex.

## 1. Extraction: overall

| Method | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| regex | 74 | 10 | 142 | 88% | 34% | 49% |
| spaCy | 190 | 8 | 26 | 96% | 88% | 92% |
| merged | 191 | 12 | 25 | 94% | 88% | 91% |

Without the context-only types (CVE and ATT&CK IDs, which the regex extractor never looks for):

| Method | Precision | Recall | F1 |
|---|---|---|---|
| regex | 88% | 37% | 52% |
| spaCy | 96% | 87% | 91% |
| merged | 94% | 88% | 90% |

## 2. Extraction per indicator type (F1, with recall in brackets)

| Type | Gold | regex | spaCy | merged |
|---|---|---|---|---|
| ip_address | 9 | 82% (78%), 1 FP | 95% (100%), 1 FP | 95% (100%), 1 FP |
| ipv6 | 1 | - (0%) | 100% (100%) | 100% (100%) |
| domain | 19 | 64% (47%) | 91% (84%) | 91% (84%) |
| url | 16 | 79% (69%), 1 FP | 97% (100%), 1 FP | 97% (100%), 1 FP |
| onion | 4 | - (0%) | 100% (100%) | 100% (100%) |
| email | 3 | - (0%) | 100% (100%) | 100% (100%) |
| hash | 6 | - (0%) | 92% (100%), 1 FP | 92% (100%), 1 FP |
| file | 46 | 56% (41%), 3 FP | 92% (85%) | 90% (87%), 3 FP |
| file_path | 33 | 63% (52%), 4 FP | 83% (79%), 4 FP | 81% (79%), 5 FP |
| registry_key | 13 | 83% (77%), 1 FP | 83% (77%), 1 FP | 83% (77%), 1 FP |
| mutex | 4 | - (0%) | 86% (75%) | 86% (75%) |
| guid | 3 | - (0%) | 100% (100%) | 100% (100%) |
| cve | 1 | - (0%) | 100% (100%) | 100% (100%) |
| attack_technique | 14 | - (0%) | 100% (100%) | 100% (100%) |
| api_import | 28 | 7% (4%) | 98% (96%) | 98% (96%) |
| command | 16 | - (0%) | 86% (75%) | 86% (75%) |

## 3. Context labels (malicious / benign / unclear)

Over gold indicators with a context label that the method extracted. The regex extractor has no context, so it says "unclear" for everything.

| Method | Labelled & extracted | Accuracy | Benign: precision | Benign: recall | Malicious: precision | Malicious: recall |
|---|---|---|---|---|---|---|
| regex | 66 | 17% | - | 0% | - | 0% |
| spaCy | 150 | 49% | 100% | 100% | 100% | 38% |
| merged | 151 | 50% | 100% | 100% | 100% | 38% |

Gold labels: 139 malicious, 13 benign, 21 unclear.

### Context labels before / after the Phase 2D follow-up

Before: nearest cue word wins (an activity verb like "contacts" counted as malicious). After: descriptors that refer to the indicator decide (", which is a legitimate ...", "is whitelisted", "both are legitimate"), activity verbs alone give "unclear", strong cues unchanged. Development set, merged method.

| | Labelled & extracted | Accuracy | Malicious labelled | Benign labelled | Benign precision | Malicious precision |
|---|---|---|---|---|---|---|
| before | 151 | 48% | 38% | 75% | 100% | 94% |
| after | 151 | 50% | 38% | 100% | 100% | 100% |

## 4. Defanged IOCs recovered

| Method | Recovered | Of |
|---|---|---|
| regex | 0 | 14 |
| spaCy | 14 | 14 |
| merged | 14 | 14 |

## 5. Malware family / threat actor names

| Method | Gold names found | Gold names | Names reported |
|---|---|---|---|
| regex | 0 | 8 | 0 |
| spaCy | 4 | 8 | 4 |
| merged | 4 | 8 | 4 |

## 6. Per artifact (F1)

| Artifact | regex | spaCy | merged |
|---|---|---|---|
| credential_stealer_browser_log | 38% | 85% | 85% |
| injection_runkey_report | 70% | 97% | 97% |
| keylogger_api_log | 42% | 91% | 91% |
| linux_botnet_advisory | 18% | 86% | 86% |
| ransomware_note_encryption_log | 33% | 94% | 92% |
| rat_c2_beacon_log | 60% | 92% | 88% |
| soc_ticket_triage_notes | 69% | 92% | 95% |
| ti_blog_loader_campaign | 53% | 96% | 96% |
| LockBit (private) | 51% | 92% | 91% |

## 7. Downstream: rules generated from regex vs merged indicators

Gemini (`gemini-3.6-flash`), temperature 0, structured output, RAG on, string tiers; one run per artifact and method. "Benign in rule" = gold benign-context indicators used as rule strings ("strong" = as a strong string). Rows from the run of 2026-12-13 (before the context follow-up) (the rules were not generated again; the context logic may have changed since).

| Method | Rules | Static PASS / WARN / FAIL | Mean strong+medium | Mean strong | Mean grounded | Benign in rule (strong) | Model failed |
|---|---|---|---|---|---|---|---|
| regex | 9 | 1 / 8 / 0 | 5.8 | 3.7 | 1.00 | 2 (2) | 0 |
| merged | 9 | 1 / 8 / 0 | 6.9 | 3.9 | 1.00 | 0 (0) | 0 |

| Artifact | regex: static, s+m, benign | merged: static, s+m, benign |
|---|---|---|
| credential_stealer_browser_log | warn, 3, 0 | warn, 4, 0 |
| injection_runkey_report | warn, 5, 0 | warn, 5, 0 |
| keylogger_api_log | warn, 4, 0 | warn, 7, 0 |
| linux_botnet_advisory | warn, 3, 0 | warn, 5, 0 |
| ransomware_note_encryption_log | warn, 9, 0 | warn, 11, 0 |
| rat_c2_beacon_log | warn, 3, 0 | warn, 4, 0 |
| soc_ticket_triage_notes | warn, 7, 1 | warn, 7, 0 |
| ti_blog_loader_campaign | warn, 6, 1 | warn, 7, 0 |
| LockBit (private) | pass, 12, 0 | pass, 12, 0 |

## 8. Same report as .txt vs .pdf (does extraction lose indicators?)

Each development text laid out as a PDF (80-character lines, so long URLs, paths and hashes are cut across lines; repeated header / footer; page numbers), read through the upload's isolated extraction and cleaning, then the merged NLP stage. Scored against the same gold.

| Artifact | Pages | .txt recall | .pdf recall | .txt F1 | .pdf F1 | Lost in PDF |
|---|---|---|---|---|---|---|
| credential_stealer_browser_log | 1 | 81% | 81% | 85% | 85% | - |
| injection_runkey_report | 1 | 93% | 93% | 97% | 97% | - |
| keylogger_api_log | 1 | 84% | 84% | 91% | 91% | - |
| linux_botnet_advisory | 1 | 75% | 75% | 86% | 86% | - |
| ransomware_note_encryption_log | 1 | 89% | 89% | 92% | 92% | - |
| rat_c2_beacon_log | 1 | 92% | 92% | 88% | 88% | - |
| soc_ticket_triage_notes | 1 | 95% | 95% | 95% | 95% | - |
| ti_blog_loader_campaign | 1 | 92% | 92% | 96% | 96% | - |
| LockBit (private) | 3 | 91% | 89% | 91% | 88% | 1 |
| **all** | | 88% | 88% | 91% | 90% | 1 |

## Which method is most effective

The merged pipeline (NLP_MODE=spacy) is the most effective method. The regex extractor alone finds only 34% of the annotated indicators (F1 49%): it has no patterns for hashes, mutexes, GUIDs, e-mail and onion addresses, commands or CVE / ATT&CK IDs, knows ten API names and recovers 0 of 14 defanged IOCs. The spaCy pipeline alone reaches F1 92% (recall 88%) and recovers 14 of 14 defanged IOCs. Merging adds the regex results back (recall 88%, F1 91%): a little precision is lost to the regex extractor's false positives (94% vs 96%), but nothing the old extractor found is ever dropped, which is the safer default. Only the NLP stage labels context: its "benign" label was right 100% of the time and found 100% of the benign mentions it extracted; "malicious" is reliable when given but often missing in structured logs that carry no cue words, so most of those stay "unclear". Downstream, with the same Gemini settings, rules built from the merged indicators had 6.9 strong/medium strings on average vs 5.8 from regex alone, with the same static validation outcomes, and 0 benign-context indicators ended up in rules vs 2 with regex alone. Limits: 9 texts annotated by the developer, one generation per artifact, no held-out set; two extractor bugs found while inspecting these results were fixed before the final run.


## Held-out check (annotated independently, never tuned on)

Not run yet: no annotated texts in `eval/nlp_gold/heldout/` (see its README).
