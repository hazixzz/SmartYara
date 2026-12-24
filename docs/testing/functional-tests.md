# SmartYARA — Functional testing (Chapter 5)

Run on 25 December 2026 against the same **local test instance** as the
security tests (`security-tests.md`, section 1): separate test database, test
accounts, template generator (no Gemini), threat intel, RAG and labs switched
off. Script: `C:\Users\ctcom\smartyara-sectest\data\functional_tests.py`;
evidence: `raw\functional_evidence.json` (round 2) and
`raw\before-fixes\functional_evidence.json` (round 1), not in git (tokens and
passwords redacted). Result: **30 of 30 passed in both rounds** (round 1
before the security fixes, round 2 after them; each run uses fresh test
accounts). The table shows round 2.

## Use cases (FYP1)

Login / Authenticate, Upload Threat Report, Extract Indicators, Generate YARA
Rule, Validate YARA Rule, Edit / Refine Rule, Approve Rule, Download / Export,
View History, Manage Users, View Audit Logs. Features outside this list are
labelled **FYP2 addition**.

| Use case | Tests |
|---|---|
| Login / Authenticate | FT-02 |
| Upload Threat Report | FT-03 (text), FT-19 (PDF: FYP2 addition) |
| Extract Indicators | FT-04 |
| Generate YARA Rule | FT-05 |
| Validate YARA Rule | FT-06, FT-10, FT-11 |
| Edit / Refine Rule | FT-07, FT-08, FT-09, FT-14 |
| Approve Rule | FT-11, FT-12 |
| Download / Export | FT-13, FT-15 |
| View History | FT-16, FT-17 |
| Manage Users | FT-23 – FT-27 |
| View Audit Logs | FT-28, FT-29, FT-30 |
| FYP2 addition | FT-01 (self-registration), FT-18 (dashboard), FT-19 (PDF reports), FT-20 / FT-21 (lab environments), FT-22 (change own password) |

## Results (round 2)

| ID | Use case | Scenario | Steps | Input | Expected | Actual | Status | Evidence |
|---|---|---|---|---|---|---|---|---|
| FT-01 | FYP2 addition (self-registration) | Register an analyst | POST `/auth/register` | new username, random 16-character password | 200, account created | 200 "User registered successfully" | Pass | FT-01 |
| FT-02 | Login / Authenticate | Log in | POST `/auth/login`, then GET `/auth/me` | the new credentials | token issued; role analyst | 200; role `analyst` | Pass | FT-02 |
| FT-03 | Upload Threat Report | Upload a text report | POST `/artifacts/upload` | synthetic report with a defanged URL, a mutex, a Run key and a "legitimate svchost.exe" | 200; artifact and draft rule version 1 | 200; artifact and rule created, version 1, status draft | Pass | FT-03 |
| FT-04 | Extract Indicators | NLP extraction with refanging and context | read the upload's indicators | same report | `https://cdn-assets-sync.top/q/gate.php` refanged, found by NLP; `svchost.exe` labelled benign | 6 indicators; URL refanged, `found_by: nlp`; `svchost.exe` context `benign` | Pass | FT-04 |
| FT-05 | Generate YARA Rule | Rule generated and compiles | read the upload result | same report | valid rule; generator recorded | `is_valid: true`, `generated_by: template` (no Gemini used) | Pass | FT-05 |
| FT-06 | Validate YARA Rule | Rule Review data | GET `/artifacts/{id}/rule` | – | rule, indicators, automated checklist | 10 checklist rows; static validation `warn` | Pass | FT-06 |
| FT-07 | Edit / Refine Rule | Save an edited rule | PUT `/rules/{id}` | a valid rule (3 strings, PE guard) | saved as version 2 | 200; version 2 | Pass | FT-07 |
| FT-08 | Edit / Refine Rule | Reject a rule that doesn't compile | PUT `/rules/{id}` | `rule broken { condition: }` | 422; no new version | 422 "Rule does not compile: line 1: syntax error…"; still 2 versions | Pass | FT-08 |
| FT-09 | Edit / Refine Rule | Restore an old version | POST `/rules/{id}/versions/1/restore` | – | copied as a new version 3 | 200; versions 3, 2, 1 | Pass | FT-09 |
| FT-10 | Validate YARA Rule | Re-validate the current version | POST `/rules/{id}/validate` | the good rule (version 4) | static validation of version 4, not stale | 200; version 4, `warn` (WARN rows: name/meta, threat intel, Environment 1, Environment 2) | Pass | FT-10 |
| FT-11 | Approve Rule / Validate YARA Rule | Approval needs the review confirmation | POST `/rules/{id}/approve` | `reviewed: false` | 400 | 400 "Confirm that you reviewed the automated results" | Pass | FT-11 |
| FT-12 | Approve Rule | Approve with justifications | POST `/rules/{id}/approve` | `reviewed: true` + a justification per WARN row | 200, approved | 200; approved; no FAIL rows | Pass | FT-12 |
| FT-13 | Download / Export | Export the approved rule | GET `/rules/{id}/export` | – | `.yar` file download | 200; `text/plain; charset=utf-8`; `attachment; filename="QPine_Loader_Test.yar"` | Pass | FT-13 |
| FT-14 | Edit / Refine Rule | Editing an approved rule returns it to draft | PUT `/rules/{id}` | changed condition | status draft | 200; status `draft` | Pass | FT-14 |
| FT-15 | Download / Export | A draft rule can't be exported | GET `/rules/{id}/export` | – | refused | 409 "Only approved rules can be exported" | Pass | FT-15 |
| FT-16 | View History | Search by file name and status | GET `/artifacts?q=ft_report&status=draft` | – | only matching artifacts, incl. the new one | 200; 1 row, all rows match | Pass | FT-16 |
| FT-17 | View History | Date filter | GET `/artifacts?date_from=2999-01-01` | – | empty list | 200; 0 rows | Pass | FT-17 |
| FT-18 | FYP2 addition (dashboard) | Dashboard counts | GET `/dashboard/stats` | – | counts of the user's data | 200; 1 artifact, 1 rule, 6 indicators | Pass | FT-18 |
| FT-19 | Upload Threat Report (PDF: FYP2 addition) | Upload a PDF report | POST `/artifacts/upload`, GET `/artifacts/{id}/rule` and `/text` | 2-page PDF generated in the test (header, footer, page numbers, URL split across lines) | text extracted, 2 pages, URL rejoined | 200; `source_type: pdf`, 2 pages, 3 indicators; extracted text contains `hxxps://cdn-assets-sync[.]top/q/gate.php` | Pass | FT-19 |
| FT-20 | FYP2 addition (lab environments) | Lab status when the labs are off | GET `/lab/status` | – | nothing offered | 200; `enabled: false`, `can_use: false`, Ubuntu SIEM `can_use: false` | Pass | FT-20 |
| FT-21 | FYP2 addition (lab environments) | Environment 1 test refused when off | POST `/rules/{id}/validate?environment=kali-lab` | – | 403 | 403 "Lab testing is not enabled on this server" | Pass | FT-21 |
| FT-22 | FYP2 addition (change own password) | Change password | POST `/auth/change-password` | current + new 18-character password | new token works; old token signed out | 200; new token 200 on `/auth/me`, old token 401 | Pass | FT-22 |
| FT-23 | Manage Users | Admin creates a user | POST `/admin/users` | new username | 200 | 200; user created | Pass | FT-23 |
| FT-24 | Manage Users | Admin changes a role | PATCH `/admin/users/{id}` | `role: admin` | role changed | 200; role `admin` | Pass | FT-24 |
| FT-25 | Manage Users | Admin disables a user | PATCH `is_active: false`, then the user logs in | correct password | login refused | 200; login 401 "Account disabled" | Pass | FT-25 |
| FT-26 | Manage Users | Admin resets a password | POST `/admin/users/{id}/reset-password` | new password | new password works | 200; login with the new password 200 | Pass | FT-26 |
| FT-27 | Manage Users | Admin can't demote themself | PATCH own account | `role: analyst` | refused | 400 "You can't remove your own admin role or disable your own account" | Pass | FT-27 |
| FT-28 | View Audit Logs | View the audit log, filtered | GET `/admin/audit-logs?action=upload` | – | only upload entries | 200; 7 entries, all `upload` | Pass | FT-28 |
| FT-29 | View Audit Logs | Verify the audit-log chain | GET `/admin/audit-logs/verify` | – | chain intact | 200; `ok: true`, 71 rows checked | Pass | FT-29 |
| FT-30 | View Audit Logs | Audit rows can't be edited | direct SQLite `UPDATE audit_logs` | `action='x'` on row 1 | refused | refused by trigger: "audit_logs is append-only" | Pass | FT-30 |

The same use cases were also exercised through the web app in a real browser
(headless Chrome, round 2): login, upload `.txt` and `.pdf`, review, approve,
export, Manage Users and View Audit Logs — 16 / 16 steps passed
(`security-tests.md`, section 7.2).

Not covered here (they need the lab VMs, switched off for these runs):
running Environment 1 (Kali analysis lab) and Environment 2 (Ubuntu SIEM)
tests. Those were exercised separately: `backend/test_phase3d.py`,
`backend/test_phase3b.py` (mocked) and the real Environment 2 run in
`siem/out/20261225-054650/summary.md`.
