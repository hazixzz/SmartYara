# SmartYARA — Setup Guide

## Prerequisites
- Python 3.11, 3.12 or 3.13 (FastAPI 0.162.6+ needs 3.11 or newer; every
  package in `requirements.txt` has Windows wheels for these three versions)
- Flutter SDK 3.x
- A Gemini API key (Google AI Studio). The NLP stage runs locally with spaCy and
  needs no key
- Git (optional, useful for cloning the repo)

---

## Quick start

1. Open PowerShell.
2. Start the backend first.
3. Then start the frontend in a second terminal.
4. Open the Flutter web app in your browser.

---

## Terminology

In SmartYARA, an "environment" is always a test VM.

| Name | Key | What it is | Status |
|------|-----|------------|--------|
| **Static validation (inside SmartYARA)** | `static` | The automatic checks the app runs on every rule version: compile (yara-python + YARA-X), lint, condition strength, grounding, clean-file scan, threat intel, ATT&CK, file type, robustness. Not an environment | runs on every rule |
| **Environment 1: Kali analysis lab** | `kali-lab` | The Kali VM with the labelled malware dataset (Phase 3D). A rule is scanned there against its family's samples, other families' samples and clean files | optional, needs `LAB_ENABLED=true` |
| **Environment 2: Ubuntu SIEM (Wazuh)** | `ubuntu-siem` | The Ubuntu VM with Wazuh (Phase 3B). An approved rule is deployed to the Wazuh manager; harmless test files dropped into a monitored folder must raise (or not raise) a level-12 YARA alert | optional, needs `LAB_ENABLED=true` |

The key is what is stored in `rule_validations.environment` and used by the
API (`POST /rules/{id}/validate?environment=static|kali-lab`,
`POST /rules/{id}/deploy` for `ubuntu-siem`). Before this
naming, static validation was called "Environment 1" (`env1`) and the Kali
lab test was the environment `dataset`:

- `init_db()` converts old database rows (`env1` → `static`, `dataset` →
  `kali-lab`) on start-up; running it again changes nothing.
- The API still accepts `environment=env1` and `environment=dataset` as
  deprecated aliases, and the approval endpoint accepts the old checklist row
  ids `dataset` / `siem_lab` for `kali_lab` / `ubuntu_siem`.
- The audit log is append-only, so entries written before the rename keep the
  old names.

---

## Step 1 — Get your API Keys (10 minutes)

### Gemini API Key (LLM for YARA generation)
1. Go to https://aistudio.google.com/app/apikey
2. Click **Create API Key**
3. Copy the key

### Google Cloud NLP API Key (optional, not needed)
The NLP stage runs locally with spaCy (see **NLP stage** below). A Google Cloud
Natural Language key is only used with `NLP_MODE=spacy+gcp`; leave
`GCP_NLP_API_KEY` empty otherwise.

---

## Step 2 — Backend Setup

Open PowerShell in the repository root and go to the backend folder:

```powershell
cd backend
```

Install the Python dependencies:

```powershell
python -m pip install -r requirements.txt
```

`requirements.txt` installs spaCy and its small English model
(`en_core_web_sm`). If the model is missing (e.g. pip skipped the URL), run:

```powershell
python -m spacy download en_core_web_sm
```

After this one download the NLP stage works fully offline. Without the model
the app still works: it falls back to the regex extractor and logs
`[nlp] spaCy unavailable, using the regex extractor: ...`.

Create the environment file:

```powershell
Copy-Item .\.env.example .\.env
```

Open `backend\.env` and fill in:
- `SECRET_KEY` (**required**, at least 32 characters). Generate one with:
  ```powershell
  python -c "import secrets; print(secrets.token_urlsafe(48))"
  ```
- `UPLOAD_ENCRYPTION_KEY` (**required**, encrypts uploaded files). Generate one with:
  ```powershell
  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```
  **Keep a safe copy of this key.** Without the exact key, encrypted uploads
  can't be read. On the first start with it, existing plain files in
  `uploads/` are encrypted (each one is checked before the plain file is removed).
- `ADMIN_USERNAME` / `ADMIN_PASSWORD`: creates the first admin account on start-up
  (only if no user with that name exists)
- `GEMINI_API_KEY` (`GCP_NLP_API_KEY` is optional, see **NLP stage**)

The server refuses to start, with a message saying what to fix, if
`SECRET_KEY` is missing, an old default or too short, or if
`UPLOAD_ENCRYPTION_KEY` is missing or invalid.

`.env` is git-ignored, so never commit it.

Run the backend server:

```powershell
python -m uvicorn main:app --reload --port 8000 --no-server-header
```

If `uvicorn` is not on PATH, use the command above with `python -m uvicorn`.

The API will be live at:
- http://127.0.0.1:8000
- http://127.0.0.1:8000/docs

**Login:** there is no default account. Set `ADMIN_USERNAME`/`ADMIN_PASSWORD` in `.env` to create an admin, or register an analyst in the app (registration always creates analysts).

---

## Step 3 — Frontend Setup

Open a second terminal and go to the frontend folder:

```powershell
cd frontend
```

Get Flutter packages:

```powershell
flutter pub get
```

Run the app on Chrome:

```powershell
flutter run -d chrome
```

Or run on Windows desktop:

```powershell
flutter run -d windows
```

If `flutter` is not recognized, make sure the Flutter SDK is installed and the `bin` folder is added to your PATH.

---

## Demo Flow (for presentation)

1. Open the app and log in with the admin account from your `.env`
2. Dashboard shows stats (0 artifacts to start)
3. Click **Upload Artifact**
4. Upload a `.txt` file containing malware-like indicators
   - Example: `CreateProcess HKEY_LOCAL_MACHINE\Software\evil.exe 192.168.1.100`
5. Backend extracts indicators and generates a YARA rule
6. Review the generated rule on the Rule Review screen
7. Edit the rule if needed, add a change note and click **Save & Validate**
   (a rule that doesn't compile is rejected and the YARA error is shown)
8. Complete the analyst checklist and click **Approve Rule**
9. Click **Export .yar** to download the approved rule
10. Open **History** (top bar) to search and filter all artifacts and rules;
    **History** on the Rule Review screen shows every version of a rule

---

## Features

- **Upload checks:** text reports (`.txt .log .json .csv .xml .md`) and PDF
  reports, at most `MAX_UPLOAD_MB` (default 5 MB); empty and other binary files
  are rejected. PDFs are read text-only in an isolated process (see **PDF
  threat reports**). Files are stored as `uploads/<random-id>.<ext>`, never
  under the name the client sent.
- **Rule generation:** Gemini → optional second Gemini model → local Ollama model
  → fallback template. Each rule records which one wrote it (`generated_by`).
- **Edit & validate:** edits are saved only if they compile with yara-python.
- **Version history:** every generated, edited or restored rule text is kept as
  a numbered version; restoring copies an old version into a new one, so
  history is never overwritten or deleted.
- **Approval:** a rule can be approved only when it compiles and every
  checklist item is ticked (checked by the server). Editing or restoring an
  approved rule sends it back to draft.
- **Export:** approved rules download as a `.yar` file with a header
  (version, approver, generator).
- **History:** search by filename and filter by status, generator and date.
- Each user only sees their own artifacts and rules; anyone else's rule
  returns 404.

---

## Security features

| Feature | Misuse case covered |
|---------|---------------------|
| Strong `SECRET_KEY` required at start-up | Forged login tokens |
| Password policy for new passwords: at least 12 characters, not a common password (registration, admin create / reset, change password; existing accounts still log in) | Brute force or credential theft |
| Self-registration switch `REGISTRATION_ENABLED` (when `false`, only admins add users and the web app hides Sign Up) | Anyone creating accounts |
| Security headers on every API response (CSP, nosniff, anti-framing, Referrer-, Permissions- and Cross-Origin policies; HSTS over HTTPS), no `Server` header | Clickjacking, MIME sniffing, server fingerprinting |
| Roles (`analyst`, `admin`), admin-only Manage Users, role checked from the DB on every request | Privilege escalation |
| Rate limits + account lockout with one generic error message | Brute-force login, username enumeration |
| Append-only, hash-chained audit log with integrity check | Tampering with or deleting log trails |
| Prompt-injection detection, neutralising and `<artifact>` delimiters | Prompt injection through artifacts |
| Uploaded files encrypted at rest (Fernet) | Exfiltrating artifacts from disk |
| CORS limited to the app's own origins | Other websites calling the API from a user's browser |
| Upload type/size/binary checks, random stored names (Phase 1) | Uploading a malicious file |
| Content check: executables, archives and Office/OLE files are refused by their bytes, whatever the file is called; a `.pdf` must start with `%PDF-`; the detected type is audited | Uploading a malware sample renamed to `.txt` or `.pdf` |
| PDFs parsed text-only in an isolated, resource-limited process (timeout, memory, CPU; no JavaScript, no attachments, no rendering); encrypted, oversized and scanned PDFs refused | Malicious upload: a weaponised PDF report |
| Log filter (`log_safety.py`) hides keys, tokens, passwords, Authorization headers, SSH key paths and the lab host; error responses carry no stack trace | Secrets leaking through logs or errors |
| Lab switch, off by default | Reaching the malware lab from an ordinary account |
| YARA `include` directives refused (422 "include directives are not allowed"); every compile goes through `yara_safe.py` with includes switched off (yara-python and YARA-X), and YARA errors carry no file names | Reading files on the server through a rule |

**Roles.** Registration always creates an `analyst`; the role can't be chosen
by the client. Admins manage users in **Admin → Manage Users**: create users,
change roles, enable/disable, unlock and reset passwords. Admins can't demote
or disable themselves, and the last active admin can't be demoted or
disabled. Role changes and disabling take effect on the very next request,
even for existing tokens. Analysts approve and export their own rules.

**Rate limits and lockout.** By default: login 5/minute and register
3/minute per IP address, uploads 10/minute per user (HTTP 429 when
exceeded). After 5 failed logins in a row, the account is locked for 15
minutes. Every failed login, including for unknown usernames and locked
accounts, gets the same message: "Invalid credentials or account locked".
An admin can unlock an account early.

**Audit log.** Logins (success, failure, lockout), registration, uploads
(including rejected uploads and which model wrote the rule), suspected
prompt injection, rule edits, restores, approvals and exports, every admin
action and every rate-limit hit are recorded with time, user, target and IP.
Passwords, tokens and keys are never logged. Each row stores the SHA-256 of
the previous row's hash plus its own fields, so changing or deleting a row
breaks the chain; database triggers also refuse any UPDATE or DELETE on the
table. **Admin → Audit Logs → Verify integrity** checks the whole chain and
names the first broken row. Approvals stay in the audit log even when a
later edit sends the rule back to draft.

**Prompt injection.** Text such as "ignore previous instructions", "you are
now", "system prompt" or a fake `</artifact>` tag is detected in the file
and its name, replaced with `[removed: possible prompt injection]` before
anything is sent to Gemini or Ollama, and the artifact is flagged (red chip
on the Rule Review screen, entry in the audit log). Artifact content is
always sent inside `<artifact>…</artifact>`, with a system instruction that
it is untrusted data. Every generated rule must still compile.

**Sessions.** Changing your password (key icon on the dashboard) or an admin
resetting it signs out every existing session of that account.

---

## PDF threat reports

Text reports (`.txt .log .json .csv .xml .md`) and **PDF reports** are
accepted. PDFs are a common malware carrier, so an uploaded PDF is treated as
untrusted and the app process never parses it.

**Accepted:** a `.pdf` file whose bytes start with `%PDF-` (at byte 0; junk in
front, as in polyglot files, is refused). A `.pdf` without that header, or an
executable / archive renamed `.pdf`, is refused like any other binary; a PDF
under a text extension (`report.txt`) is still refused.

**Isolated extraction** ("Isolated Sandbox" in the FYP1 architecture,
`backend/pdf_text/`): the bytes go to a separate Python process
(`pdf_text/worker.py`, started with `-E -B` in an empty temporary folder),
which returns only plain page text as JSON. It uses **pypdf** and only calls
`page.extract_text()`: nothing is rendered, PDF JavaScript is never run (pypdf
has no JavaScript engine) and embedded files / attachments are never opened.

| Limit | Default | Setting |
|---|---|---|
| Upload size | 5 MB | `MAX_UPLOAD_MB` |
| Pages | 50 | `PDF_MAX_PAGES` |
| Wall-clock time, then the process is killed | 20 s | `PDF_TIMEOUT` |
| Extracted characters | 500,000 | `PDF_MAX_CHARS` |
| Memory of the extraction process | 512 MB | `PDF_MEMORY_MB` |

What is enforced where:

| | Windows (this machine) | Linux / macOS |
|---|---|---|
| Wall-clock timeout + kill | yes | yes |
| Memory | Job Object: per-process memory limit | `RLIMIT_AS` (set by the worker on itself) |
| CPU time | Job Object: user-time limit | `RLIMIT_CPU` |
| No child processes | Job Object: 1 active process | – |
| No file writes | – (empty temp working folder, `-B`) | `RLIMIT_FSIZE 0`, `RLIMIT_NOFILE 32` |
| Killed when the parent closes the job | yes (`KILL_ON_JOB_CLOSE`) | timeout kill |

The limits actually in force are returned with the result and written to the
upload's audit entry (`pdf_limits`). If a limit can't be set, the timeout
still applies and the audit entry says so. The Windows limits are exercised by
`test_pdf_upload.py` (a worker that allocates 800 MB is stopped); the Linux
`setrlimit` path was written for Linux but not run on this Windows machine.

**Refused, with a message and an `upload_rejected` audit entry:** encrypted
PDFs, PDFs over `PDF_MAX_PAGES`, PDFs with no text layer ("This PDF has no
text layer (scanned). OCR isn't supported."), unreadable PDFs, extraction
timeouts and resource-limit stops. Nothing is stored for a refused upload.

**Cleaning** (`pdf_text/clean.py`) before the NLP stage: Unicode normalised
(ligatures, smart quotes, zero-width characters, soft hyphens); page numbers
and headers / footers repeated on most pages removed; URLs, paths, defanged
hosts and hashes cut across lines rejoined; hyphenated words rejoined (a
hyphen inside an indicator is kept); wrapped command lines continued;
whitespace normalised. Defanged forms are kept for the NLP stage to refang.

**Storage:** the original PDF is stored encrypted like any upload; the cleaned
extracted text is stored encrypted next to it and is what the NLP stage, RAG
and the model see. Rule Review shows **Extracted from PDF (N pages)** and
**View extracted text** (`GET /artifacts/{id}/text`, owner only).

**Limitation:** scanned PDFs (images only) are refused: there is no OCR.
Layout-heavy PDFs (tables, multiple columns) may extract in an odd order;
check the extracted text. In the evaluation, the same 9 development reports
laid out as PDFs (80-character lines, headers, footers, page numbers) gave the
same recall as the .txt versions (88%); 1 of 216 indicators was lost (a long
wrapped command line).

---

## NLP stage: indicator extraction (Phase 2D)

The first step of every upload turns the report text into indicators. It runs
**locally**: spaCy (`en_core_web_sm`) on this machine, no API key, no network.
Code: `backend/nlp/`.

**Pipeline** (`nlp/pipeline.py`):

1. **Security entities** (`nlp/patterns.py`, a spaCy component that runs
   before the statistical NER so it can't relabel them): IPv4/IPv6, domains,
   URLs, onion addresses, e-mail addresses, MD5/SHA-1/SHA-256 hashes, file
   names and paths (Windows, `%VAR%`, Unix), registry keys, mutexes, GUIDs,
   CVE IDs, ATT&CK technique IDs and command lines. **Defanged** forms are
   recognised and refanged: `1[.]2[.]3[.]4`, `hxxp://`, `hXXps`, `[.]com`,
   `(dot)`, `[dot]`, `[:]//`, `[@]`, `(at)`. The registry-key, hash, mutex and
   file-name patterns are the existing ones (moved / reused, not copied).
2. **EntityRuler**: Windows API names (token pattern) and a gazetteer of
   1,041 malware families and 590 threat actors built from local data:
   MITRE ATT&CK malware and groups (not "tools", which are mostly legitimate
   utilities), the RAG knowledge base's family names and the Environment 1
   dataset families (`python -m nlp.build_gazetteer`). A plain English word
   that is also a family name ("Chaos") counts only with a malware word in the
   same sentence.
3. **spaCy NER**: organisations and products (filtered), shown as context.
4. **Sentence context** (`nlp/context.py`): each indicator is labelled
   **malicious / benign / unclear**. Descriptors that refer to the indicator
   decide first: "the legitimate svchost.exe", "update.microsoft.com, which is
   a legitimate Microsoft update server", "teams_helper.exe is whitelisted",
   "…; both are legitimate services" (a list shares its descriptor; when
   they disagree, benign wins). Otherwise the nearest strong cue in the
   same clause decides ("C2", "beacon", "dropped", "payload", "persistence",
   "exfiltrates", "ransom" … vs "legitimate", "benign", "signed by
   Microsoft" …). Activity verbs ("contacts", "connects to", "resolves",
   "uses", "reads") are weak: alone they give **unclear**. Negation flips a
   cue ("not malicious" → benign, "not legitimate" → malicious); cue words
   inside an indicator (`c2-update.top`) don't count.

**Merge** (`nlp/__init__.py`): the result is the spaCy indicators **merged**
with the regex extractor's (`nlp/regex_extractor.py`). Regex results are
never dropped (before Phase 2D, any answer from Google replaced them). Every
indicator records **Found by** (`nlp` / `regex` / `both`), its **context** and
the cue, and whether it was **defanged** in the report. CVE and ATT&CK IDs are
shown but not used as rule strings.

**Effect on rules:** the context label is passed to the candidate strings and
the rule builder. An indicator the report calls legitimate / benign is never
a **strong** string (capped at medium, with the reason in the string report),
and the model's prompt marks it "benign context". Nothing else in the tiering
changed.

**Rule Review** shows the indicators as a table (Type, Value, Found by,
Context) and the detected family, actor and organisation names.

**`NLP_MODE`** (`backend/.env`):

| Value | What runs |
|---|---|
| `spacy` (default) | spaCy pipeline merged with the regex extractor, offline |
| `regex` | the regex extractor alone (the old behaviour; for evaluation) |
| `spacy+gcp` | as `spacy`, plus Google Cloud Natural Language entities, **only if** `GCP_NLP_API_KEY` is set. The key is sent in the `x-goog-api-key` header, never in the URL |

If spaCy or its model is missing, the regex extractor is used and the log
says so; an upload never fails because of the NLP stage.

**Privacy:** in the default mode spaCy runs on this machine and **no report
text leaves it** for extraction. (Rule generation still sends the
neutralised artifact excerpt to Gemini when Gemini is configured; the local
Ollama model keeps everything local.) Google NLP is contacted only in
`spacy+gcp` mode with a key.

**For the report:** "semantic similarity" in SmartYARA means the RAG
embeddings: rules in the knowledge base and the uploaded artifact are
embedded with `nomic-embed-text` (local, through Ollama) and compared by
cosine similarity to pick example rules (Phase 2B). The NLP stage itself does
not use embeddings.

**Evaluation (Objective 1):** `python eval/nlp_eval.py [--downstream]`
compares regex vs spaCy-only vs merged on a hand-annotated gold set
(`eval/nlp_gold/`: 9 texts, ~216 indicators; annotation policy in its
README) and, with `--downstream`, the rules Gemini generates from each.
Tables for Chapter 5: `eval/nlp_eval/out/summary.md`. For an independent
check, annotate 3 public report excerpts yourself in
`eval/nlp_gold/heldout/` (guide in its README) and run with `--heldout`: that
set is scored separately, totals only, and nothing is tuned on it.

---

## Rule quality: structured output, RAG and ATT&CK (Phase 2B)

**Structured output** (`STRUCTURED_OUTPUT=true`, the default). The model no
longer writes YARA text. Gemini (JSON schema) and Ollama (`format`) return a
JSON object: rule name, description, threat level, tags, strings (text, hex
or regex, with allowed modifiers and the indicator each came from), the
condition and a short **rationale**. `backend/rule_builder.py` then writes
the rule:

- **Grounding:** a string is kept only if its value really appears in the
  artifact or its extracted indicators; made-up strings are dropped and counted.
- **Escaping and validation:** text strings are escaped correctly; hex and
  regex strings are syntax-checked.
- **Condition policy (enforced in code):** with 2 or more strings, at least 2
  must match (`2 of them`, never `any of them`); `or true`, a lone file-type
  check (`uint16(0) == 0x5A4D or ...`) and references to undefined strings are
  repaired. The checker computes the fewest strings that can fire a condition
  (`n_required`), which the evaluation also reports.
- **Not too strict either:** with 5 or more strings, a condition that needs
  80% or more of them (e.g. `all of them` with 7 strings) is relaxed to
  `max(2, ceil(0.6 x n)) of them` (`CONDITION_MAX_REQUIRED_RATIO`), e.g.
  all of 7 → 5 of 7, so small variants still match. The rationale says so.
- **Name and meta set by code:** the model's rule name is cleaned (no invented
  dates, at most 64 characters; generic names like `MalwareArtifact` become
  e.g. `SmartYARA_ProcessInjection_RunKey_report`), and `date`, `author`,
  `generated_by` and `version` are always filled in by SmartYARA.
- **One repair attempt:** if the JSON can't be used or the rule doesn't
  compile, the error is sent back to the same model once; then the next model
  in the chain is tried, and finally the template.
- `STRUCTURED_OUTPUT=false` keeps the old raw-YARA prompt for comparison.

**RAG** (`RAG_ENABLED=true`). For each artifact, the indicators and a short
excerpt are embedded with Ollama `nomic-embed-text`, and the `RAG_TOP_K` most
similar real rules from the knowledge base are added to the prompt as **style
examples only** (their strings are dropped unless they appear in the
artifact). Rules are ranked by a hybrid score, `0.7 x cosine + 0.3 x keyword
overlap` (`RAG_OVERLAP_WEIGHT`), where the overlap counts distinctive
indicators and API names the rule shares with the artifact; only rules
scoring at least `RAG_MIN_SCORE` (0.55) are used. The threshold was
calibrated on 5 sample artifacts: see
[backend/eval/rag_calibration.md](backend/eval/rag_calibration.md) (cosine
alone could not tell relevant from unrelated rules). The rules used are stored with the generated
rule and shown on Rule Review as **"Based on similar rules"**. If Ollama or
the knowledge base is unavailable, RAG is skipped with a log line and the
upload still works.

**ATT&CK hints.** `backend/rag/attack_map.json` maps Windows APIs (e.g.
CreateRemoteThread, VirtualAllocEx, WriteProcessMemory, RegSetValueEx,
URLDownloadToFile, CryptEncrypt) and strings (Run keys, `vssadmin delete
shadows`, ...) to MITRE ATT&CK technique IDs. Matches are added to the rule as
tags and `mitre_attack` meta, and shown on Rule Review. They are hints, not proof.

Rule Review shows all of this in a **"Why this rule"** panel.

### Building the knowledge base

Needs Ollama running with the embedding model (`ollama pull nomic-embed-text`).
From `backend/`:

```powershell
python rag/build_kb.py --limit 500        # quick: about 4-5 minutes, 3.6 MB
python rag/build_kb.py --rebuild          # all 2,938 usable core rules: about 11 minutes, 20.7 MB
python rag/build_kb.py --rebuild --exclude-family emotet,qakbot   # hold families out
```

- The first run downloads the YARA-Forge **core** package (1.7 MB zip, 7.5 MB
  of rules) into `rag/downloads/`.
- Of its 5,081 rules, 2,127 come from repositories with no licence and are
  skipped by default (`--include-unlicensed` to use them), and 16 don't
  compile on their own; about 2,940 are usable.
- Measured on a GTX 1650: the full build took 673 s (about 3.5 minutes of
  parsing, then about 6 rules per second of embedding) and made a 20.7 MB
  file. Each batch is saved, so an interrupted build continues where it
  stopped when you run the same command again.
- **Rebuild the knowledge base** (`--rebuild`) after changing the embedding
  model or `rag/build_kb.py`. Changes to the ranking (`rag/kb.py`, the
  `RAG_*` settings) don't need a rebuild.
- To check what RAG retrieves, run `python eval/calibrate_rag.py`: it prints the
  top 5 rules per sample artifact with cosine, overlap and final scores.
- Use `--rules-dir path\to\rules` for local `.yar` files (e.g. a clone of
  Neo23x0 signature-base) instead of downloading.
- `--exclude-family a,b` leaves those families out (matched in rule names,
  family meta, tags and descriptions), so you can evaluate on malware the
  knowledge base has never seen.
- `rag/kb.sqlite` and `rag/downloads/` are git-ignored. Sources and licences:
  [backend/rag/SOURCES.md](backend/rag/SOURCES.md).

### Running the evaluation

`backend/eval/run_eval.py` runs the generation pipeline directly (a
temporary database; your data is not touched) for several configurations and
writes `results.csv`, `summary.md` (a Markdown table for the report) and every
rule as `.yar` into `backend/eval/out/<timestamp>/`.

```powershell
python eval/run_eval.py --dry-run         # 2 built-in artifacts, Ollama + template
python eval/run_eval.py --artifacts path\to\artifacts --benign path\to\clean_files `
    --samples path\to\samples --configs gemini:structured:rag,gemini:raw:norag,ollama:structured:rag,ollama:raw:norag,template
```

- A configuration is `provider:mode:rag`: provider `gemini`, `ollama` or
  `chain`; mode `structured` or `raw`; `rag` or `norag`; or `template`.
- `--benign`: clean files; any match is a false positive.
- `--samples`: files to detect; a sample belongs to an artifact when its name
  starts with the artifact's name (e.g. `emotet1.txt` → `emotet1_dump.bin`).
- Columns: generated_by, compiled, repaired, latency_s, n_strings, n_dropped,
  strings_grounded_ratio, condition_type, n_required, rag_sources, self_match,
  false_positive_hits, detection_hit.
- Indicators come from the regex extractor by default (deterministic); add
  `--use-nlp` to use the app's NLP stage (`NLP_MODE`, default spaCy merged
  with regex).
- A 4th part `tiered` (default) or `basic` picks the Phase 2C or Phase 2B
  builder, e.g. `gemini:structured:rag:basic`. Phase 2C columns: target_family,
  target_type, confidence, fp_risk, n_strong / n_medium / n_weak,
  mitre_techniques, ti_verified, tightened and core_match (the strings match
  the artifact with the file-type check removed, since text samples are not
  PE files).
- Phase 3A: static validation runs on every rule; columns static_status,
  n_pass, n_warn, n_fail, static_fails, yara_x_ok, benign_hits, n_strong_medium, has_wide,
  companion_rule, detected_techniques, observed_behaviours, and a second
  summary table.
- Reproducibility: `--temperature` sets both models' sampling temperature
  (default **0** in the evaluation; the app keeps 0.2). `--repeat N` runs every
  configuration N times per artifact (column `run`, rule files `__runN.yar`)
  and adds a **stability table**: per artifact, the share of runs that agree
  with the most common string set, condition and detected techniques (100% =
  every run gave the same rule), e.g.
  `--configs gemini:structured:rag --repeat 3`.

---

## Rule strength (Phase 2C)

Every generated rule is now checked string by string, and the condition is
built from how strong each string is.

**1. What kind of string is it?** Each string is classified as `hash`,
`domain`, `ip`, `url`, `email`, `file_name`, `file_path`, `registry_key`,
`mutex`, `ransom_note_text`, `command_line`, `api_name` or `generic_text`
(`backend/intel/classify.py`).

**2. Threat intelligence (TI).** IOCs (hashes, domains, IPs, URLs, file
names, mutexes) are looked up in **ThreatFox, URLhaus, MalwareBazaar**
(abuse.ch, `ABUSECH_AUTH_KEY`), **AlienVault OTX** (`OTX_API_KEY`) and
**VirusTotal** (`VT_API_KEY`, off unless `VT_ENABLED=true`; at most 4
requests a minute for the free tier). Each string gets a verdict with the
source and a link:

| Verdict | Meaning |
|---------|---------|
| `verified_family` | A provider lists it for the rule's target family |
| `verified_other_family` | Known malicious, but for another family (warning) |
| `malicious_unattributed` | Known malicious, no family given |
| `unknown` | No provider knows it (or no key / timeout / rejected key) |
| `known_benign` | OTX whitelists it (e.g. `example.com`, or `api.telegram.org`, which malware abuses but every Telegram client contains); the string becomes weak and is not family evidence |
| `not_applicable` | Not an IOC (API names, text, commands) |

- Results are cached in the `ti_cache` table for `TI_CACHE_TTL_HOURS` (24).
- Uploads never wait long: lookups get `TI_SYNC_BUDGET` seconds (10); the rest
  finish in the background and Rule Review shows "threat-intel lookups still
  running". **Refresh threat intel** asks again (rate limited, audited).
- **Privacy:** only the indicator values (e.g. a domain or a hash) are sent
  to these services, never the uploaded file or its text. Lookups can reveal
  to the provider that you are investigating that indicator. `TI_ENABLED=false`
  turns all lookups off.
- **Target family** comes from the model (`target_family`), the RAG rules it
  was based on, and TI. If they disagree, Rule Review shows a warning.

**3. Benign corpus (false positives).** `python eval/make_benign_corpus.py`
copies about 300 clean Windows files (System32 executables, DLLs and text
files, each up to 20 MB) into `backend/benign_corpus/` with a SHA-256
`manifest.json`. The folder is git-ignored; never commit it. Every string is
counted against it (cached in `benign_cache`), and each finished rule is
scanned against it.

**4. Tiers.** Each string becomes `strong`, `medium` or `weak`:

- **strong**: TI-verified for the family, mutexes, long ransom-note text,
  distinctive file names and paths; found in no clean file.
- **medium**: domains, IPs, URLs, hashes, registry keys, or a strong string
  found in exactly one clean file.
- **weak**: API names, command lines, generic text, common file names, or
  anything found in 2 or more clean files.
- Strings in at least `BENIGN_DROP_THRESHOLD` (5%) of clean files are dropped.

Strings are named by tier (`$s_strong_1`, `$s_med_1`, `$s_weak_1`) and the
condition needs **at least 1 strong string OR 2 medium, AND N strings in
total** (e.g. `(1 of ($s_strong_*) or 2 of ($s_med_*)) and 2 of them`), so no
single IOC is required on its own; weak strings can only add to the count,
never fire the rule alone. Every rule gets an **FP risk** (low / medium /
high) with the reason, in its meta and in the API. Confidence is set by code
(see Phase 3A). `STRING_TIERS=false` goes back to the Phase 2B builder.

**5. File-type targeting.** The rule's target is detected from its strings:

| Target | Condition guard |
|--------|-----------------|
| Windows PE | `uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and filesize < 20MB` |
| Linux ELF | `uint32(0) == 0x464C457F and filesize < 20MB` |
| script / ransom note / document | file size only (`< 1MB` / `< 200KB` / `< 20MB`) |
| memory / unknown | none |

When an artifact has both binary strings and ransom-note evidence, SmartYARA
writes **two rules in the same `.yar`**: the main rule (PE) and a companion
`<name>_RansomNote` rule (see Phase 3A). They are kept in one rule text so that
versions, editing, approval and export keep working as before.

**6. Benign scan and one tightening.** After generation the rule is scanned
against the corpus. If it matches clean files, SmartYARA tightens it once:
it drops the strings that matched, or if that is not possible, requires more
strings. The result (before and after) is stored and shown.
`validation/sample_scan.py` tests a rule on real labelled samples in the Kali
lab (Phase 3D, below).

**7. Evidence-based ATT&CK.** Techniques come only from the rule's own
strings (`rag/attack_map.json`), each with the string that proves it. IDs are
checked against the official MITRE ATT&CK STIX data (unknown, revoked or
deprecated IDs are dropped). If the family is a known ATT&CK software entry
(e.g. LockBit 2.0 = S1199), techniques the family is known for are marked
"also listed by ATT&CK for this family", but never added without evidence.
Download or update the data (about 50 MB, git-ignored) from `backend/`:

```powershell
python intel/update_attack.py
```

**Rule Review** has a **Strength** panel: FP risk, confidence, target type and
family, benign-scan result, every string with its kind, tier, TI verdict
(with links) and clean-file hits, and the ATT&CK techniques with evidence.
Editing or restoring a rule re-runs the analysis (TI from the cache only).

---

## Rule quality, static validation and the automated review (Phase 3A)

### Rule-quality rules (all families; no family-specific values in code)

- **Candidates.** Besides the model's strings, `intel/candidates.py` lists
  every usable string in the artifact: extracted indicators, file names, onion
  hosts, GUIDs, mutexes, unusual file extensions, quoted note phrases,
  commands and hashes. If the model's strings give fewer than
  `RULE_MIN_STRONG_MEDIUM` (4) strong/medium strings, the best candidates are
  added, so a variant with one changed IOC still matches. Every candidate is
  reported as kept / dropped / not used, with the reason (Rule Review →
  intel API `candidates`).
- **Never strong:** generic file names (`payload.bin`, `update.exe`,
  `config.ini`, ...: one list in `intel/classify.py`) are at most medium, weak
  if a clean file has them. Private IPs are weak. Hashes are never rule strings
  (a file can't contain its own hash); they are threat-intel evidence for the
  family only.
- **Not network IOCs:** dotted .NET/Java names (`System.Drawing.Bitmap`) are
  not domains, and version numbers that look like IPs (`4.0.0.0`,
  `16.10.0.0`) are not IPs (both found by the Phase 3D dataset test, where
  they matched every .NET program). Byte tables such as `X:\:`:d:h:|:` are
  not file paths (a Windows path can't contain `: | < > " ? *` after the
  drive). An artifact that states "File type: ELF"
  targets Linux ELF, as "PE32 executable" targets Windows PE.
- **GUIDs** are their own kind: medium, strong if TI-verified or the artifact
  says the GUID is a mutex.
- **Brittle strings are dropped:** log lines with timestamps or PIDs, strings
  longer than `STRING_MAX_LEN` (80; not URLs, registry keys or paths),
  sandbox file names containing a hash, file names cut from the sample's own
  hash (`FE5127.ico` for MD5 `FE51279A...`), random temp names (`73E.tmp`),
  links to the analysis report. User-profile paths (`C:\Users\Admin\...`)
  become the file name.
- **String diversity:** a rule mixes kinds of string, so a variant that
  changes one kind of IOC (e.g. new onion addresses) is still caught. At most
  `RULE_MAX_PER_KIND` (2) strings of one kind; onion addresses count as one
  kind whether written as a URL or a host, and `http://x.onion` next to
  `x.onion` is one IOC. Every strong candidate whose kind has room, and the best
  strong/medium candidate of each kind not used yet, are added before topping
  up; a strong string of a new kind is never left out as "not needed" while
  `RULE_MAX_STRINGS` isn't reached. The candidates report says
  "kind cap" / "same indicator" for what was left out.
- **Weak cap:** at most `RULE_MAX_WEAK` (4) weak strings, never more than
  strong+medium + 2; the most specific are kept. `RULE_MAX_STRINGS` caps the
  total.
- **Encoding:** text strings of Windows PE, ransom-note and unknown-type rules
  get `ascii wide` (Windows programs often store text as UTF-16; for an
  unknown type it costs little) unless the
  artifact names one encoding for that string; `nocase` only for domains,
  URLs, file names/paths, registry keys and extensions.
- **Companion ransom-note rule:** when the artifact has ransom-note file
  names, onion addresses or note phrases and the main target is a binary,
  `<name>_RansomNote` is added (no PE check, `filesize < 200KB`, ascii wide)
  from a mix of note strings: note file names, note phrases, contact e-mails
  and at most 2 onion addresses (same diversity rules); it needs at least 2
  strong/medium ones and always uses "2 of them" (the model's N is for the
  main rule). Both rules are in the same version, exported together in
  one `.yar` and validated separately.
- **ATT&CK, two lists:** *detected techniques* have their evidence string IN
  the rule and go into `meta.mitre_attack`; *observed behaviours* have
  evidence only in the artifact (e.g. API calls left out because clean
  software uses them) and are shown in the UI and rationale, never in meta.
  Both are validated against the STIX data.
- **Meta:** `malware_family` keeps the version label from the report
  (`LockBit 2.0`, not `LockBit`), `reference` lists the threat-intel links
  behind the verdicts, `mitre_attack` only the detected techniques.

### Confidence policy (set by code, never by the model)

| Level | When |
|-------|------|
| high | ≥ 1 IOC verified by threat intel for the target family, 0 clean-file hits, ≥ 3 strong/medium strings, **and a passing real-sample test**: Environment 1: Kali analysis lab (Phase 3D) or Environment 2: Ubuntu SIEM (Wazuh) (Phase 3B) |
| medium | static validation passes (no FAIL), no passing environment test yet |
| low | otherwise, or the Ubuntu SIEM test failed, or the Kali analysis lab test matched clean files |

A rule that was never tested on real samples can't be high. The reason is
shown with the level and added to the rationale.

### Static validation (inside SmartYARA)

`backend/validation/static_validation.py` validates the current version of a rule (each
YARA rule in it separately) and stores the report in the `rule_validations`
table (environment `static`). It runs automatically after generation and
after every saved edit or restore; **Re-validate** (`POST /rules/{id}/validate`)
runs it again.

| Check | Fails when | Warns when |
|-------|-----------|------------|
| Compiles (yara-python, YARA-X) | a compiler rejects the rule | YARA-X not installed / warnings |
| Lint | `or true`, a file-type check that matches alone | generic name, missing meta, duplicate/unused strings, < 4 bytes, brittle strings, no `wide` on PE text, over-strict ratio |
| Condition strength | can match on weak strings alone, or with weak + 1 medium and no strong | single-string rule |
| Grounding | under half the strings are in the artifact | some strings aren't |
| Benign scan | any clean-file match (files listed) | no corpus |
| Threat intel | a string is linked to another family | nothing verifiable (says why) |
| ATT&CK | a detected technique has no evidence | no evidence at all: nothing detected and nothing observed. Nothing detected but behaviours observed in the artifact with evidence is a PASS with that note (meta `mitre_attack` stays detected-only) |
| File type | meta says PE/ELF but no magic check, or a magic check on a note/script | no file type decided |
| Robustness | – | < 3 strong/medium, or one IOC required on its own |
| Confidence, self-check | info only | |

Environment 1: Kali analysis lab writes to the same table with environment
`kali-lab`; Environment 2: Ubuntu SIEM (Wazuh) (Phase 3B) uses
`ubuntu-siem`. The names are in `backend/validation/environments.py`.

### Automated review checklist and approval

The six manually ticked items are replaced by ten automated rows from
static validation: Rule compiles (yara-python + YARA-X) · Name & meta complete ·
Strings relevant, grounded & robust · Condition strength · No false positives
on clean files · IOCs verified by threat intel · MITRE mapping backed by
evidence · Correct file-type targeting & encoding · Tested in Environment 1: Kali analysis lab
(row id `kali_lab`, Phase 3D, see below) · Tested in Environment 2: Ubuntu SIEM (Wazuh) (row id
`ubuntu_siem`, Phase 3B, see below).

The **Automated review** panel lists the three steps: Static validation (its
status and version), Environment 1: Kali analysis lab (its latest result, or
why there is none) and Environment 2: Ubuntu SIEM (Wazuh) (its latest
result per test file, or why there is none). Users who can't use a lab see
the eight static rows, plus a lab row only when a result is stored (see
[Users without a test lab](#users-without-a-test-lab)).

The analyst stays in the loop: they tick **I reviewed the automated results**
and press Approve. The server blocks approval if any row is FAIL, if the rule
changed after its last validation (re-validate first), or if a WARN row has
no justification (at least 10 characters). The approval stores a snapshot of
the rows, the justifications and the validation it was based on, and the
audit log records them. Rules approved before Phase 3A keep showing their old
manual checklist.

---

## Environment 1: Kali analysis lab — labelled-dataset evaluation (Phase 3D)

Rules are tested on **real malware samples and clean files** before
Environment 2: Ubuntu SIEM (Wazuh). The samples (from MalwareBazaar) live **only inside the Kali VM**. The
full procedure, the safety rules and how results are counted are in
[backend/eval/dataset/README.md](backend/eval/dataset/README.md).

- **Safety.**
  - The laptop reaches Kali only over key-only SSH (`validation/kali.py`),
    and refuses any `KALI_HOST` outside `LAB_SUBNET`.
  - Samples stay as password-protected zips, are extracted only to
    `/dev/shm` for a scan and deleted right after, and are never executed.
  - Kali gets internet (NAT) only for the download, between the
    `before-dataset` and `after-download` snapshots.
- **Dataset (`eval/dataset/build_dataset.py`).**
  - Up to 20 samples per family (`DATASET_FAMILIES`), chosen for variety.
  - A label check with the YARA-Forge reference rules ("label confirmed" or
    not).
  - About 1,000 clean Windows PE files from this laptop and 500 Linux ELF
    files from Kali.
  - Separate clean *index* files, used only to filter strings.
- **Split and inputs.** For each family, a seeded split puts 3 samples in
  train and the rest in test.
  - The `strings` of the training samples (shared by ≥ 2 of them, minus
    clean-index strings) become a report-like artifact.
  - Optionally, a real report goes in `eval/dataset/reports/<family>.txt`.
  - Rules made from threat-intel-sourced reports and then checked with the
    same threat intel are partly circular; the strings-from-samples input
    avoids that.
- **Evaluation (`eval/dataset/run_dataset_eval.py`).**
  - Each family × input × config is generated with the normal pipeline at
    temperature 0 and scanned on Kali with `yara -s`.
  - It reports recall, precision, false positives on other families and on
    clean files, the main rule vs the companion rule, which string kinds
    carry detection, and results with and without label-unconfirmed
    samples.
  - The baseline is the family's YARA-Forge rules. `--repeat N` adds
    stability.
- **In the app.**
  - **Test in Kali analysis lab** on Rule Review calls
    `POST /rules/{id}/validate?environment=kali-lab` (deprecated alias:
    `environment=dataset`). The rule's owner or an admin can use it; it is
    rate limited and audited.
  - The result is stored in `rule_validations` (environment `kali-lab`),
    returned as `kali_lab` by `GET /rules/{id}/validation`, and feeds the
    checklist row **Tested in Environment 1: Kali analysis lab**:
    - pass: recall ≥ `DATASET_MIN_RECALL` (0.7) and 0 FP;
    - warn: not run, no samples for the family, low recall or other-family
      matches;
    - fail: any clean-file match.
  - The result also feeds the confidence.
  - If Kali is unreachable, the endpoint returns 503 with a short friendly
    message, and nothing else is affected.
  - **FP risk says how it was measured.** It is `low (estimated)` (string
    tiers + benign corpus) until a Kali analysis lab test of the same rule
    text. Then it is recalculated from the measured false-positive rates,
    e.g. `low (tested)` = 0 of ≥1,000 clean files. The Kali lab box shows
    recall, precision and the false-positive rates. The model never sets
    `confidence` or `fp_risk`.
- **Honest metrics.**
  - "Effective" recall counts rules static validation blocks as 0, because
    the app can't approve them.
  - Every macro average uses the same families, including those with no
    reference rule (counted as 0).
  - Results: Gemini 33% raw, 8% effective, vs 13% for the YARA-Forge
    reference over all 7 families.
  - Clustering the training samples into variants raised effective recall
    from 8% to 19% (18–20% over 3 runs) on the four families whose rules
    pass static validation, with 0 false positives in every run. The reference scored 13%
    on the same samples.
  - Because clusters beat K=3 in every run, **`DATASET_TRAIN_MODE=clusters`
    is the default for the dataset evaluation**. Normal uploads are not
    affected.
  - Details are in the dataset README.

---

## Environment 2: Ubuntu SIEM (Wazuh) — deployment test (Phase 3B)

An approved rule is deployed to a real SIEM and must raise the right alerts.
One Ubuntu VM runs Wazuh all-in-one (manager, indexer, dashboard) and
monitors itself (agent 000). Following Wazuh's proof of concept
[Detecting malware using YARA integration](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-malware-yara-integration.html):
file integrity monitoring watches `/var/yara-test/` in real time, a new or
changed file runs the YARA active response with every SmartYARA rule, and a
match becomes a **level-12 alert in group `yara`** with the rule name, file
path, agent and SHA-256. Setup, verify and undo: [siem/SETUP.md](siem/SETUP.md);
architecture and demo script: [docs/siem-architecture.md](docs/siem-architecture.md).
An optional Windows 11 endpoint raises the same alerts:
[siem/windows/GUIDE.md](siem/windows/GUIDE.md).

**Deploy to Ubuntu SIEM** (Rule Review, approved rules only, hidden when the
lab can't be used) calls `POST /rules/{id}/deploy`: the rule is compiled with
`yara_safe` (include directives refused), written atomically to the Wazuh
manager, then three harmless files generated from the rule are dropped one
at a time: a **match** file (a PE/ELF header without code plus the rule's
strings), a **near-miss** file (too few strings) and a **clean** file. For
each file the Wazuh indexer is asked for the alert (`wazuh-alerts-*`,
`rule.groups: yara`), the file is also scanned directly with yara, and it is
deleted. The result is stored with environment `ubuntu-siem`:

| Checklist row | When |
|---|---|
| PASS | the match file (and target-family real samples that match) alert; the near-miss, clean and other-family files don't |
| WARN | not run yet, or the lab is unavailable (lab users only: for users without a lab the row is left out until a result exists) |
| FAIL | an alert on a near-miss / clean / other-family file, or no alert although the direct scan matched |

A passing test counts toward **high** confidence like Environment 1; a failed
one makes it low. Command line (same checks, all deployed rules):
`python siem/deploy_rules.py --rule-id N` and `python siem/siem_test.py`
(`--real-samples N` adds samples from the Kali dataset; they go Kali → Ubuntu
directly, are never executed and are deleted right after). Results also go
to `siem/out/<time>/` (CSV + `summary.md`, git-ignored).

---

## Lab switch

The labs (Environment 1: Kali analysis lab and Environment 2: Ubuntu SIEM
(Wazuh)) are optional. SmartYARA works without it: upload,
generate, static validation, review, approve and export.

| Setting | Default | Meaning |
|---------|---------|---------|
| `LAB_ENABLED` | `false` | `false`: no SSH or lab connection is ever attempted, not even by the dataset scripts. Set `true` on the machine that has the lab |
| `LAB_ACCESS` | `admin` | Who may use an enabled lab: `admin` or `all` |

- `GET /lab/status` returns `{enabled, available, can_use, reason}` for
  Environment 1 and the same under `ubuntu_siem` for Environment 2. It checks
  a lab only when it is enabled and the user may use it (short timeout,
  cached for 60 s), and never returns the host, user, key path or subnet.
- **Test in Kali analysis lab** and **Deploy to Ubuntu SIEM** are hidden
  unless their `can_use` is true. The server enforces
  the same rule: 403 when the lab is off or not for this user, 503 when it
  can't be reached. All are audited.
- New lab endpoints should call `require_lab()` (`main.py`) first.

### Users without a test lab

The server decides, separately for each lab and for each user, what the
checklist shows (`validation/lab_view.py`). The web app only displays it.

| The user… | The lab's checklist row |
|---|---|
| can use the lab (`LAB_ENABLED=true` and `LAB_ACCESS` includes them) | No change: **Tested in Environment 1: Kali analysis lab** / **Tested in Environment 2: Ubuntu SIEM (Wazuh)**, the same buttons and approval rules. A lab that is enabled but can't be reached right now still shows a WARN, "Not available on this server — static validation only, confidence capped at medium" |
| can't use it, and the rule has no stored result for it | Left out of the checklist and the Automated review panel. It is not counted in the overall status and needs no justification |
| can't use it, but a result is stored for this exact rule text | Shown under a plain name, **Malware sample test** or **SIEM test**. A FAIL still blocks approval and a WARN still needs a justification |

When the malware sample test is left out, the panel shows one neutral line
(information, not a warning): "This rule has not been tested on real malware.
Test it in your own environment before relying on it." The approval snapshot
and the `rule_approve` audit entry record `lab_testing`: whether lab testing
was available to the approver, which labs weren't, and which rows were left
out.

Confidence is not raised because of this: **high** still needs a passing lab
test. For users without a lab, explanations use plain words. Reasons such as
"not tested in the Kali analysis lab or the Ubuntu SIEM yet" become "not tested
on real malware", and no VM names appear anywhere.

---

## Future work: public deployment

SmartYARA is built to run locally. Before putting it on the internet, add:

- **Daily per-user quotas** for uploads and rule generation: the per-minute
  limits don't cap a day's model and threat-intel use.
- **Trusted-proxy client IPs:** behind a reverse proxy every request seems to
  come from the proxy, so rate limits and audit entries need the real client
  address from a trusted proxy only.
- **Production start-up checks:** refuse to start with development settings
  (e.g. localhost origins, no HTTPS, interactive API docs left open).
- **HTTPS** (finding L4 of the security tests): serve the API and the web app
  over HTTPS at hosting, with HSTS (see below).

(The registration switch, `REGISTRATION_ENABLED`, was added after the
security tests; set it to `false` online.)

### Hosting the web app: security headers

The API sends its own security headers (CSP `default-src 'none'`,
`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
`Permissions-Policy`, Cross-Origin policies; HSTS when reached over HTTPS)
and no `Server` header when started with `--no-server-header`. The web app is
static files (`flutter build web`), so the web server that hosts them must
send these headers. This set was checked in Chrome with the release build
(login, upload `.txt` and `.pdf`, review, approve, export, admin pages: no CSP
violations, no console errors); replace `https://api.example.org` with the
API's address:

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval' https://www.gstatic.com; style-src 'self' 'unsafe-inline'; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://api.example.org https://www.gstatic.com https://fonts.gstatic.com; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Strict-Transport-Security: max-age=31536000; includeSubDomains   (HTTPS only)
```

Why the exceptions: Flutter loads CanvasKit (WebAssembly) from
`www.gstatic.com` and fonts from `fonts.gstatic.com`, compiles WebAssembly
(`'wasm-unsafe-eval'`) and inserts `<style>` elements at run time
(`style-src 'unsafe-inline'`; ZAP reports this as a Medium alert). To drop the
Google hosts, build with `flutter build web --no-web-resources-cdn` and remove
them from the CSP. A `Cross-Origin-Embedder-Policy: require-corp` header is
not set because it would block those CDN resources. Hide the web server's
version (e.g. nginx `server_tokens off`).

---

## API endpoints

All endpoints except register/login need `Authorization: Bearer <token>`.
`/admin/...` endpoints return 403 for analysts.

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/auth/config` | Public: `registration_enabled`, the password rule (for the login screen) |
| POST | `/auth/register` | Create an analyst account (rate-limited; 403 when `REGISTRATION_ENABLED=false`; password at least 12 characters, not a common one) |
| POST | `/auth/login` | Log in, returns a JWT access token (rate-limited, lockout) |
| GET | `/auth/me` | Current user, with role and status from the database |
| POST | `/auth/change-password` | Change your own password; signs out other sessions, returns a new token |
| POST | `/artifacts/upload` | Upload a text artifact; extracts indicators, generates and validates a rule (version 1) with rationale, RAG sources and ATT&CK hints |
| GET | `/artifacts` | List my artifacts with rule status; filters `q`, `status`, `generated_by`, `date_from`, `date_to` |
| GET | `/artifacts/{artifact_id}/rule` | The artifact's rule, indicators and checklist items |
| PUT | `/rules/{rule_id}` | Save an edited rule as a new version (422 if it doesn't compile) |
| GET | `/rules/{rule_id}/versions` | List a rule's versions, newest first |
| GET | `/rules/{rule_id}/versions/{version}` | One version's full text |
| POST | `/rules/{rule_id}/versions/{version}/restore` | Copy an old version into a new version |
| GET | `/rules/{rule_id}/intel` | Strength analysis: strings with kind, tier, TI verdict and clean-file hits; target family and type; confidence; FP risk; benign scan; ATT&CK with evidence |
| POST | `/rules/{rule_id}/intel/refresh` | Ask the TI providers again, bypassing the cache (rate limited, audited) |
| GET | `/rules/{rule_id}/validation` | Latest static validation report and automated checklist (`stale` if the rule changed since); `kali_lab` / `ubuntu_siem`: the latest Environment 1 / Environment 2 result for this rule text |
| POST | `/rules/{rule_id}/validate[?environment=static]` | Re-run the analysis and static validation (rate limited, audited). `environment=env1`: deprecated alias |
| POST | `/rules/{rule_id}/validate?environment=kali-lab[&family=...]` | Test the rule in Environment 1: Kali analysis lab (labelled dataset), then re-run static validation (owner or admin, subject to the lab switch; rate limited, audited; 403 if the lab is off or not for this user, 503 if unreachable). `environment=dataset`: deprecated alias. `environment=ubuntu-siem`: 400, use `/deploy` |
| POST | `/rules/{rule_id}/deploy` | Environment 2: Ubuntu SIEM (Wazuh): deploy an approved rule to the Wazuh manager, test it with harmless match / near-miss / clean files, store the result, re-run static validation (owner or admin, subject to the lab switch; rate limited, audited; 409 if not approved, 403 lab off, 503 unreachable) |
| GET | `/lab/status` | Whether this user can run lab tests: `{enabled, available, can_use, reason}`, and `ubuntu_siem` with the same keys |
| POST | `/rules/{rule_id}/approve` | Approve: `{"reviewed": true, "justifications": {row_id: text}}`; blocked by FAIL rows or a stale validation. Old row ids `dataset` / `siem_lab` are accepted for `kali_lab` / `ubuntu_siem` |
| GET | `/rules/{rule_id}/export` | Download an approved rule as `.yar` |
| GET | `/dashboard/stats` | Counts of artifacts, rules, approved/draft rules, indicators |
| GET | `/admin/users` | Admin: list users (role, active, last login, lockout) |
| POST | `/admin/users` | Admin: create a user with a role |
| PATCH | `/admin/users/{user_id}` | Admin: change `role`, `is_active`, or `unlock` |
| POST | `/admin/users/{user_id}/reset-password` | Admin: set a new password (also clears a lockout) |
| GET | `/admin/audit-logs` | Admin: audit entries, newest first; filters `user`, `action`, `date_from`, `date_to`, paging `limit`/`offset` |
| GET | `/admin/audit-logs/verify` | Admin: check the hash chain, report the first broken row |

Interactive docs: http://127.0.0.1:8000/docs

---

## Settings (`backend/.env`)

| Setting | Default | Purpose |
|---------|---------|---------|
| `SECRET_KEY` | **required** | Signs login tokens; at least 32 characters |
| `UPLOAD_ENCRYPTION_KEY` | **required** | Fernet key that encrypts uploaded files; keep a safe copy |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / empty | Creates the first admin on start-up if that username doesn't exist |
| `FRONTEND_ORIGINS` | empty | Extra allowed browser origins (localhost/127.0.0.1 on any port always allowed) |
| `LOGIN_RATE_LIMIT` / `REGISTER_RATE_LIMIT` / `UPLOAD_RATE_LIMIT` | `5/minute` / `3/minute` / `10/minute` | Per IP (login, register) and per user (upload) |
| `LOGIN_MAX_FAILURES` / `LOCKOUT_MINUTES` | `5` / `15` | Failed logins in a row before lockout, and its length |
| `GEMINI_API_KEY` | – | Gemini key; without it Gemini is skipped |
| `GEMINI_MODEL` | `gemini-3.6-flash` | Main Gemini model |
| `GEMINI_FALLBACK_MODEL` | empty (recommended: `gemini-3.5-flash-lite`) | Second Gemini model; flash-lite kept answering in 2-4 s while the full models returned 503/429 |
| `GEMINI_OVERLOAD_ATTEMPTS` / `GEMINI_FALLBACK_RESERVE` | `2` / `30` | Attempts on an overloaded (429/503) model before trying the next one; seconds of the budget kept for the fallback model |
| `GEMINI_TIMEOUT` / `GEMINI_TOTAL_BUDGET` | `90` / `90` | Seconds per Gemini request / for all Gemini attempts |
| `OLLAMA_ENABLED`, `OLLAMA_URL`, `OLLAMA_MODEL` | `true`, `http://127.0.0.1:11434`, `qwen2.5-coder:3b` | Local backup model |
| `OLLAMA_NUM_CTX` | `6144` | Ollama context size (6144 fits fully on a 4 GB GPU with the 3B model) |
| `STRUCTURED_OUTPUT` | `true` | JSON output + rule builder; `false` = old raw-YARA prompt |
| `RAG_ENABLED` | `true` | Add similar knowledge-base rules to the prompt |
| `RAG_TOP_K` / `RAG_MIN_SCORE` | `3` / `0.55` | How many similar rules, and the minimum hybrid score (calibrated) |
| `RAG_OVERLAP_WEIGHT` | `0.3` | Weight of keyword overlap in the hybrid score (the rest is cosine) |
| `CONDITION_MAX_REQUIRED_RATIO` | `0.6` | With 5+ strings, a condition needing 80%+ of them is relaxed to this share |
| `RAG_KB_PATH` / `RAG_EMBED_MODEL` | `backend/rag/kb.sqlite` / `nomic-embed-text` | Knowledge base file and Ollama embedding model |
| `STRING_TIERS` | `true` | Phase 2C tiered builder; `false` = Phase 2B builder |
| `TI_ENABLED` | `true` | Threat-intel lookups on or off |
| `ABUSECH_AUTH_KEY` | – | abuse.ch key (ThreatFox, URLhaus, MalwareBazaar); free at https://auth.abuse.ch/ |
| `OTX_API_KEY` | – | AlienVault OTX key |
| `VT_API_KEY` / `VT_ENABLED` | – / `false` | VirusTotal key; used only when enabled (4 requests/minute) |
| `TI_TIMEOUT` / `TI_SYNC_BUDGET` / `TI_CACHE_TTL_HOURS` | `8` / `10` / `24` | Seconds per request / seconds an upload waits for TI / hours a result is cached |
| `INTEL_REFRESH_RATE_LIMIT` | `5/minute` | Per user, for **Refresh threat intel** |
| `BENIGN_DIR` | `backend/benign_corpus` | Clean-file corpus; if missing, the benign checks are skipped |
| `BENIGN_DROP_THRESHOLD` | `0.05` | Drop strings found in at least this share of clean files |
| `RULE_MAX_WEAK` / `RULE_MAX_STRINGS` | `4` / `20` | Most weak strings / strings in a rule |
| `RULE_MAX_PER_KIND` | `2` | Most strings of one kind in a rule (e.g. 2 onion addresses), so rules mix kinds |
| `RULE_MIN_STRONG_MEDIUM` | `4` | Top a rule up from the artifact's candidates until it has this many strong/medium strings |
| `STRING_MAX_LEN` | `80` | Longer strings are dropped as brittle (not URLs, registry keys or paths) |
| `VALIDATE_RATE_LIMIT` | `10/minute` | Per user, for **Re-validate** and **Test in Kali analysis lab** |
| `LAB_ENABLED` / `LAB_ACCESS` | `false` / `admin` | Lab switch: use the test environments at all, and by whom (`admin` or `all`) |
| `KALI_HOST` / `KALI_USER` / `KALI_SSH_KEY` | – | Environment 1: Kali analysis lab VM (an IP inside `LAB_SUBNET`), its SSH user and private key path (forward slashes) |
| `LAB_SUBNET` | – | The host-only lab network; anything outside it is refused |
| `KALI_DATASET_DIR` | `/opt/smartyara-dataset` | Dataset folder on Kali |
| `UBUNTU_HOST` / `UBUNTU_USER` | – | Environment 2: Ubuntu SIEM (Wazuh) VM (an IP inside `LAB_SUBNET`) and its SSH user |
| `UBUNTU_SSH_KEY` | `KALI_SSH_KEY` | SSH key for the Ubuntu VM |
| `WAZUH_INDEXER_URL` / `_USER` / `_PASSWORD` | – | The Wazuh indexer (alerts); the password is never logged or put on a command line |
| `WAZUH_INDEXER_VIA` | `ssh` | `ssh`: query the indexer on the VM itself (all-in-one listens on 127.0.0.1 only); `direct`: from this computer |
| `SIEM_KALI_KEY` | `~/.ssh/smartyara_siem` | Real samples only: a lab-only key on Kali for copying zips straight to the Ubuntu VM |
| `DATASET_FAMILIES` | `LockBit,AgentTesla,RedLineStealer,Remcos,AsyncRAT,Formbook,Mirai` | Families downloaded and evaluated |
| `DATASET_MIN_RECALL` | `0.7` | Recall needed to pass **Tested in Environment 1: Kali analysis lab** |
| `DATASET_TRAIN_MODE` | `clusters` | Dataset evaluation only: one rule per variant cluster of the training samples (`clusters`, beat K=3 in every run of the final comparison) or one rule from all K training samples (`k`). Normal uploads are not affected |
| `DATASET_TRAIN_K` | `5` (clusters) / `3` (k) | Training samples per family in the dataset split |
| `TI_ENRICH` | `false` | Show extra ThreatFox IOCs for the target family as "suggested, not in the artifact" (never added to the rule; see `backend/eval/dataset/README.md` for why it is off) |
| `NLP_MODE` | `spacy` | `spacy` (local spaCy merged with regex), `regex` (regex only), `spacy+gcp` (+ Google NLP if a key is set); see **NLP stage** |
| `NLP_MAX_CHARS` | `200000` | spaCy reads at most this much of an artifact; the regex extractor always reads all of it |
| `NLP_SPACY_MODEL` | `en_core_web_sm` | The spaCy model |
| `GCP_NLP_API_KEY` | – | Optional; used only with `NLP_MODE=spacy+gcp` (sent in a header) |
| `MAX_UPLOAD_MB` | `5` | Largest accepted upload |
| `ALLOWED_EXTENSIONS` | `txt,log,json,csv,xml,md,pdf` | Accepted upload types (keep the frontend picker in sync) |
| `REGISTRATION_ENABLED` | `true` | `false`: `/auth/register` returns 403 and the web app hides Sign Up; admins still add users |
| `PDF_MAX_PAGES` / `PDF_TIMEOUT` / `PDF_MAX_CHARS` / `PDF_MEMORY_MB` | `50` / `20` / `500000` / `512` | PDF extraction limits (see **PDF threat reports**) |
| `DB_PATH` / `UPLOAD_DIR` | `smartyara.db` / `uploads` | Database file and upload folder (the tests use temporary ones) |

When the backend starts on an older database, it adds the new columns and
tables in place and first saves a copy as `smartyara.db.<timestamp>.bak`.

---

## Running the tests

From `backend/` (no API keys or network needed; the tests use a temporary
database, their own test-only secrets, and never call Gemini or Ollama):

```powershell
python test_indicators.py
python test_phase2d.py
python test_pdf_upload.py
python test_fixes_2d.py
python test_siem_helper.py
python test_windows_endpoint.py
python test_security_fixes.py
python test_phase1.py
python test_phase2a.py
python test_phase2b.py
python test_fixes_2b.py
python test_phase2c.py
python test_phase3a.py
python test_phase3d.py
python test_lab_switch.py
python test_no_lab.py
python test_yara_includes.py
python test_rename.py
python test_phase3b.py
```

`test_phase3d.py`, `test_lab_switch.py` and `test_phase3b.py` mock SSH, Kali
and the Wazuh indexer: they never touch a sample or a lab VM.
`test_no_lab.py` covers users without a lab (lab off, lab on as admin, lab
on as analyst, stored PASS / WARN / FAIL results); nothing in it can connect.

`test_phase2b.py` uses a fake Ollama and a tiny fake knowledge base, so it
needs neither Ollama nor `rag/kb.sqlite`. `test_phase2c.py` uses mocked
threat-intel answers, a fake ATT&CK bundle and a tiny clean-file folder, so
it needs no keys, network, STIX download or benign corpus.

They also run under `pytest` if you install it (`python -m pytest`). For the frontend:

```powershell
cd frontend
flutter analyze
```

---

## Important notes

- The frontend expects the backend at `http://127.0.0.1:8000`
- Make sure the backend is running before logging in
- If no API keys are set, the backend falls back to regex-based extraction
- **Export .yar** downloads the file in the web app (Chrome); on Windows
  desktop use **Copy Rule** instead

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `uvicorn` not found | Run `python -m uvicorn main:app --reload --port 8000 --no-server-header` |
| `flutter` not found | Add Flutter SDK `bin` to PATH and restart PowerShell |
| Cannot fetch `http://127.0.0.1:8000/auth/login` | Ensure backend is running on port 8000 |
| CORS error in Flutter web | Verify backend is live and running at `http://127.0.0.1:8000` |
| `yara-python` install fails | `pip install yara-python --break-system-packages` |
| `[attack] ATT&CK data not installed` / checklist WARN "ATT&CK data not installed" | Run `python intel/update_attack.py` from `backend/` (needs internet once). Until then evidence-backed techniques are kept, marked unverified; nothing is dropped |
| `[nlp] spaCy unavailable` in the log | Run `python -m spacy download en_core_web_sm`; until then the regex extractor is used |
| Gemini API errors | The app uses a fallback YARA template |


cd C:\Users\ctcom\OneDrive\Documents\GitHub\SmartYara\backend
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000 --no-server-header


cd C:\Users\ctcom\OneDrive\Documents\GitHub\SmartYara\frontend
$env:Path = "$PWD\..\flutter\bin;$env:Path"
flutter pub get
flutter run -d chrome
