# SmartYARA — Setup Guide

## Prerequisites
- Python 3.11, 3.12 or 3.13 (FastAPI 0.162.6+ needs 3.11 or newer; every
  package in `requirements.txt` has Windows wheels for these three versions)
- Flutter SDK 3.x
- Google Cloud account (for NLP API + Gemini)
- Git (optional, useful for cloning the repo)

---

## Quick start

1. Open PowerShell.
2. Start the backend first.
3. Then start the frontend in a second terminal.
4. Open the Flutter web app in your browser.

---

## Step 1 — Get your API Keys (10 minutes)

### Gemini API Key (LLM for YARA generation)
1. Go to https://aistudio.google.com/app/apikey
2. Click **Create API Key**
3. Copy the key

### Google Cloud NLP API Key
1. Go to https://console.cloud.google.com
2. Create a project (or use an existing one)
3. Enable **Cloud Natural Language API**
4. Go to **APIs & Services → Credentials → Create API Key**
5. Copy the key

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
- `GEMINI_API_KEY`, `GCP_NLP_API_KEY`

The server refuses to start, with a message saying what to fix, if
`SECRET_KEY` is missing, an old default or too short, or if
`UPLOAD_ENCRYPTION_KEY` is missing or invalid.

`.env` is git-ignored, so never commit it.

Run the backend server:

```powershell
python -m uvicorn main:app --reload --port 8000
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

- **Upload checks:** only text files (`.txt .log .json .csv .xml .md`), at most
  `MAX_UPLOAD_MB` (default 5 MB); empty and binary files are rejected. Files are
  stored as `uploads/<random-id>.<ext>`, never under the name the client sent.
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
| Roles (`analyst`, `admin`), admin-only Manage Users, role checked from the DB on every request | Privilege escalation |
| Rate limits + account lockout with one generic error message | Brute-force login, username enumeration |
| Append-only, hash-chained audit log with integrity check | Tampering with or deleting log trails |
| Prompt-injection detection, neutralising and `<artifact>` delimiters | Prompt injection through artifacts |
| Uploaded files encrypted at rest (Fernet) | Exfiltrating artifacts from disk |
| CORS limited to the app's own origins | Other websites calling the API from a user's browser |
| Upload type/size/binary checks, random stored names (Phase 1) | Uploading a malicious file |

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

---

## API endpoints

All endpoints except register/login need `Authorization: Bearer <token>`.
`/admin/...` endpoints return 403 for analysts.

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/auth/register` | Create an analyst account (rate-limited) |
| POST | `/auth/login` | Log in, returns a JWT access token (rate-limited, lockout) |
| GET | `/auth/me` | Current user, with role and status from the database |
| POST | `/artifacts/upload` | Upload a text artifact; extracts indicators, generates and validates a rule (version 1) |
| GET | `/artifacts` | List my artifacts with rule status; filters `q`, `status`, `generated_by`, `date_from`, `date_to` |
| GET | `/artifacts/{artifact_id}/rule` | The artifact's rule, indicators and checklist items |
| PUT | `/rules/{rule_id}` | Save an edited rule as a new version (422 if it doesn't compile) |
| GET | `/rules/{rule_id}/versions` | List a rule's versions, newest first |
| GET | `/rules/{rule_id}/versions/{version}` | One version's full text |
| POST | `/rules/{rule_id}/versions/{version}/restore` | Copy an old version into a new version |
| POST | `/rules/{rule_id}/approve` | Approve with the completed checklist |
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
| `GEMINI_FALLBACK_MODEL` | empty | Optional second Gemini model |
| `GEMINI_TIMEOUT` / `GEMINI_TOTAL_BUDGET` | `90` / `90` | Seconds per Gemini request / for all Gemini attempts |
| `OLLAMA_ENABLED`, `OLLAMA_URL`, `OLLAMA_MODEL` | `true`, `http://127.0.0.1:11434`, `qwen2.5-coder:3b` | Local backup model |
| `GCP_NLP_API_KEY` | – | Google NLP; without it indicators come from regex |
| `MAX_UPLOAD_MB` | `5` | Largest accepted upload |
| `ALLOWED_EXTENSIONS` | `txt,log,json,csv,xml,md` | Accepted upload types (keep the frontend picker in sync) |
| `DB_PATH` / `UPLOAD_DIR` | `smartyara.db` / `uploads` | Database file and upload folder (the tests use temporary ones) |

When the backend starts on an older database, it adds the new columns and
tables in place and first saves a copy as `smartyara.db.<timestamp>.bak`.

---

## Running the tests

From `backend/` (no API keys or network needed; the tests use a temporary
database, their own test-only secrets, and never call Gemini or Ollama):

```powershell
python test_indicators.py
python test_phase1.py
python test_phase2a.py
```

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
| `uvicorn` not found | Run `python -m uvicorn main:app --reload --port 8000` |
| `flutter` not found | Add Flutter SDK `bin` to PATH and restart PowerShell |
| Cannot fetch `http://127.0.0.1:8000/auth/login` | Ensure backend is running on port 8000 |
| CORS error in Flutter web | Verify backend is live and running at `http://127.0.0.1:8000` |
| `yara-python` install fails | `pip install yara-python --break-system-packages` |
| NLP returns no indicators | The app falls back to regex extraction automatically |
| Gemini API errors | The app uses a fallback YARA template |


cd C:\Users\ctcom\OneDrive\Documents\GitHub\SmartYara\backend
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000


cd C:\Users\ctcom\OneDrive\Documents\GitHub\SmartYara\frontend
$env:Path = "$PWD\..\flutter\bin;$env:Path"
flutter pub get
flutter run -d chrome
