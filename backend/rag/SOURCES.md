# RAG knowledge base: rule sources and licences

The knowledge base (`rag/kb.sqlite`, built by `rag/build_kb.py`) is a **local,
private index** used only to show the LLM a few similar real rules as style
examples. It is **not committed or redistributed**: `rag/kb.sqlite` and
`rag/downloads/` are git-ignored. Every rule in it keeps its name, repository,
repository URL and licence, so attribution is preserved (see the `rules`
table: `repository`, `repository_url`, `license`).

## Primary source: YARA-Forge

- Project: https://github.com/YARAHQ/yara-forge (by the YARA HQ community)
- Package used: **core** (`yara-forge-rules-core.zip`), release `20261129`,
  5,081 rules from 33 public repositories, quality-checked by YARA-Forge.
- Licence of the YARA-Forge **tool** repository: GPL-3.0. The rule packages
  are collections of other people's rules: **each rule keeps the licence of
  the repository it comes from**, recorded in the package's section headers
  and often in the rule's own `license` meta field.

### Repositories in the core package

The licence column is the first line of the licence block YARA-Forge records
for that repository; read the repository's LICENSE for the full terms.
Repositories marked **NO LICENSE SET** publish no licence, which by default
means all rights reserved; `build_kb.py` **skips them** unless you pass
`--include-unlicensed` (2,127 of the 5,081 core rules).

| Repository | Licence (as stated by the repository) | Rules in core package | In the --limit 500 KB |
|---|---|---|---|
| [Malpedia](https://github.com/malpedia/signator-rules) | NO LICENSE SET | 1621 | 0 |
| [Signature Base](https://github.com/Neo23x0/signature-base) | # Detection Rule License (DRL) 1.1 | 1053 | 179 |
| [SEKOIA](https://github.com/SEKOIA-IO/Community) | # Detection Rule License (DRL) 1.1 | 700 | 119 |
| [DitekSHen](https://github.com/ditekshen/detection) | Copyright 2021 by ditekSHen (https://github.com/ditekshen/detection). | 602 | 103 |
| [FireEye-RT](https://github.com/mandiant/red_team_tool_countermeasures) | BSD 2-Clause License | 143 | 24 |
| [Volexity](https://github.com/volexity/threat-intel) | Copyright 2022 by Volexity, Inc. | 132 | 22 |
| [Arkbird SOLG](https://github.com/StrangerealIntel/DailyIOC) | NO LICENSE SET | 123 | 0 |
| [CAPE](https://github.com/kevoreilly/CAPEv2) | Cuckoo Sandbox is copyrighted by the Cuckoo Foundation and is licensed under | 121 | 21 |
| [RussianPanda](https://github.com/RussianPanda95/Yara-Rules) | NO LICENSE SET | 102 | 0 |
| [GCTI](https://github.com/chronicle/GCTI) | NO LICENSE SET | 89 | 0 |
| [ESET](https://github.com/eset/malware-ioc) | Copyright (c) 2014-2018 ESET spol. s r.o. | 56 | 7 |
| [Trellix ARC](https://github.com/advanced-threat-research/Yara-Rules) | Apache License | 50 | 9 |
| [HarfangLab](https://github.com/HarfangLab/iocs) | NO LICENSE SET | 38 | 0 |
| [EmbeeResearch](https://github.com/embee-research/Yara-detection-rules) | NO LICENSE SET | 34 | 0 |
| [SecuInfra](https://github.com/SIFalcon/Detection) | NO LICENSE SET | 33 | 0 |
| [AvastTI](https://github.com/avast/ioc) | NO LICENSE SET | 30 | 0 |
| [WithSecureLabs](https://github.com/WithSecureLabs/iocs) | BSD 2-Clause License | 24 | 4 |
| [BlackBerry](https://github.com/mikesxrs/Open-Source-YARA-rules) | NO LICENSE SET | 21 | 4 |
| [SBousseaden](https://github.com/sbousseaden/YaraHunts) | NO LICENSE SET | 17 | 0 |
| [Elceef](https://github.com/elceef/yara-rulz) | MIT License | 16 | 2 |
| [R3c0nst](https://github.com/fboldewin/YARA-rules) | NO LICENSE SET | 15 | 0 |
| [Cod3nym](https://github.com/cod3nym/detection-rules) | ## Detection Rule License (DRL) 1.1 | 10 | 2 |
| [Cluster25](https://github.com/mikesxrs/Open-Source-YARA-rules) | NO LICENSE SET | 8 | 0 |
| [NCSC](https://github.com/mikesxrs/Open-Source-YARA-rules) | NO LICENSE SET | 8 | 0 |
| [CadoSecurity](https://github.com/mikesxrs/Open-Source-YARA-rules) | NO LICENSE SET | 7 | 1 |
| [craiu](https://github.com/craiu/yararules) | GNU GENERAL PUBLIC LICENSE | 7 | 1 |
| [Telekom Security](https://github.com/telekom-security/malware_analysis) | MIT License | 6 | 1 |
| [Check Point](https://github.com/mikesxrs/Open-Source-YARA-rules) | NO LICENSE SET | 4 | 0 |
| [Dr4k0nia](https://github.com/dr4k0nia/yara-rules) | # Detection Rule License (DRL) 1.1 | 4 | 1 |
| [Synacktiv](https://github.com/synacktiv/synacktiv-rules) | # Detection Rule License (DRL) 1.1 | 3 | 0 |
| [DelivrTo](https://github.com/delivr-to/detections) | NO LICENSE SET | 2 | 0 |
| [Microsoft](https://github.com/mikesxrs/Open-Source-YARA-rules) | NO LICENSE SET | 1 | 0 |
| [ArtifactDrop](https://github.com/matthieugras/artifact-drop) | NO LICENSE SET | 1 | 0 |

## Optional source: Neo23x0 signature-base

- Project: https://github.com/Neo23x0/signature-base (Florian Roth)
- Licence: **Detection Rule License (DRL) 1.1**: free use, modification and
  sharing, provided the author attribution and licence notice supplied with the
  rules are kept. 1,053 of its rules are already included in YARA-Forge core.
- To use the full collection: clone it and run
  `python rag/build_kb.py --rules-dir path/to/signature-base/yara`.

## How SmartYARA uses the rules

- Only for retrieval: the top `RAG_TOP_K` similar rules are put into the LLM
  prompt as **style and structure examples**, with an instruction not to copy
  their strings unless the same text appears in the uploaded artifact (the rule
  builder also drops any string that doesn't appear in the artifact).
- The rule names and repositories used for each generated rule are stored with
  it (`yara_rules.rag_sources`) and shown on the Rule Review screen as
  "Based on similar rules".
- `--exclude-family` holds malware families out of the knowledge base so the
  evaluation can test SmartYARA on families it has not seen.
