# SmartYARA — Environment 2: Ubuntu SIEM (Wazuh) architecture

## Terminology

| Name | Key | What it is |
|---|---|---|
| **Static validation** | `static` | Checks inside SmartYARA on every rule version (compile, lint, strength, clean files, threat intel, ATT&CK). Not an environment |
| **Environment 1: Kali analysis lab** | `kali-lab` | Kali VM with the labelled malware dataset; measures recall and false positives |
| **Environment 2: Ubuntu SIEM (Wazuh)** | `ubuntu-siem` | Ubuntu VM with Wazuh; checks that a deployed rule raises the right SIEM alerts |

An "environment" is always a test VM.

## Machines

| Machine | Address | Role |
|---|---|---|
| Windows host | host-only adapter on `192.168.150.0/24` | Runs the SmartYARA backend (FastAPI + SQLite) and the Flutter web app; reaches the VMs only by SSH (key-only, BatchMode) |
| Ubuntu 26.04 VM | `192.168.150.10` | **Environment 2: Ubuntu SIEM (Wazuh)**: Wazuh 4.14.11 all-in-one (manager, indexer, dashboard), YARA 4.5.5; monitors itself as agent `000`; no internet |
| Windows 11 VM `Employee-PC` (optional) | `192.168.150.40` (planned) | A Wazuh agent (4.14.11) with YARA 4.5.5; watches only `C:\yara-test`; harmless files only. Setup: `siem/windows/GUIDE.md` |
| Kali VM (optional) | `192.168.150.30` | **Environment 1: Kali analysis lab**; for Environment 2 only the optional source of real samples |

Every SSH call checks first that the host is an IP inside `LAB_SUBNET`, and
nothing connects at all unless `LAB_ENABLED=true`. The API never returns a
VM's address to non-admins.

## Data flow (deploy and test one rule)

1. **Approve.** The analyst reviews the static validation checklist and
   approves the rule in SmartYARA (only approved rules can be deployed).
2. **Deploy.** *Deploy to Ubuntu SIEM* → `POST /rules/{id}/deploy`
   (owner or admin, lab switch, rate limit, audit). The backend compiles the
   rule with `yara_safe` (includes off), refuses `include`, and over SSH
   writes it to `~/smartyara-stage/rules/`. The root helper
   `smartyara-siem sync-rules` checks it again and moves it atomically into
   `/var/ossec/etc/yara/rules/smartyara/`. The manifest records rule id,
   version, sha256 and time; the live sha256 must equal it.
3. **Generate test files** (on Windows, from the rule): **match** = PE/ELF
   header without code + the rule's strings; **near-miss** = too few strings;
   **clean** = header + plain text. Each is checked with a local compile.
4. **Drop.** Each file is written into `/var/yara-test/` (one at a time).
5. **FIM.** Wazuh syscheck (realtime) sees the new file → alert
   100300/100301 (level 7).
6. **Active response.** The FIM alert runs `yara.sh` (`yara_linux`). It
   scans the file with every SmartYARA rule and writes
   `wazuh-yara: INFO - Scan result: <rule> <file> sha256=<hash>` to
   `active-responses.log`.
7. **Alert.** Wazuh reads that log, the decoder extracts `yara_rule`,
   `yara_scanned_file` and `yara_sha256`, and rule **108001** raises a
   **level-12 alert in group `yara`**. It is stored in the indexer
   (`wazuh-alerts-*`) and shown in the dashboard.
8. **Read back.** The backend queries the indexer for alerts on that path
   (over SSH with `curl`, TLS verified against the Wazuh root CA,
   credentials on stdin). It records alerted y/n, latency (drop → alert
   timestamp) and alert IDs.
9. **Cross-check.** The same file is scanned directly with `yara`; Wazuh
   and the direct scan must agree.
10. **Clean up.** The file is deleted.
11. **Store and score.** The result is stored in `rule_validations` with
    environment `ubuntu-siem`. Static validation runs again: checklist row
    *Tested in Environment 2: Ubuntu SIEM (Wazuh)* (PASS / WARN / FAIL), and
    a pass counts toward high confidence.

Optional real samples (`siem/siem_test.py --real-samples N`): Kali copies a
password zip **directly to the Ubuntu VM** (lab-only key on Kali, never through
the Windows host). The VM extracts it only into `/var/yara-test/`, it is
never executed, and it is deleted right after.

## Windows endpoint (optional)

Same chain on an employee's computer: file in `C:\yara-test` → FIM alert
100304/100303 (level 7) → the manager tells that agent to run `yara.bat`
(`yara_windows`) → `smartyara-scan.ps1` reads the file and scans it with the
exported rule → the same log line as on Ubuntu → the same decoder and rule
**108001** (level 12). The rule is copied to the VM by hand
(`siem/windows/export_rule.py`); the web app deploys to the Ubuntu manager only.

## Diagrams to draw (for the report)

1. **Deployment diagram:** Windows host (SmartYARA backend + web app) →
   host-only network `192.168.150.0/24` → Ubuntu VM (Wazuh manager, indexer,
   dashboard, YARA, `/var/yara-test/`) and the optional Kali VM; the arrow
   Kali → Ubuntu for real samples only.
2. **Sequence diagram:** the eleven data-flow steps above (Analyst →
   SmartYARA → SSH → helper → FIM → active response → decoder/rule 108001 →
   indexer → SmartYARA).
3. **Wazuh rule chain:** syscheck 554/550 → 100301/100300 → active
   response `yara_linux` → `active-responses.log` → `yara_decoder` →
   108001 (level 12, group `yara`) / 108002 (errors).
4. **Trust boundaries:** sudoers drop-in (fixed helper subcommands only),
   key-only SSH, subnet check, `LAB_ENABLED`/`LAB_ACCESS` switch, include
   block, test files deleted.
5. **Three validation layers:** Static validation → Environment 1: Kali
   analysis lab → Environment 2: Ubuntu SIEM (Wazuh) → confidence.

## Demo script (about 5 minutes)

Before: start the Ubuntu VM, then the backend (`LAB_ENABLED=true`) and the
web app. Open the Wazuh dashboard (`https://192.168.150.10`) in a second tab.
With `LAB_ACCESS=admin` (the default) log in as an **admin** (admins may
deploy any user's approved rule); with `LAB_ACCESS=all` the rule's owner can.

1. **SmartYARA, History** → open the approved Remcos rule (generated by
   the Environment 1 pipeline, approved after static validation). Show the
   Automated review: *Static validation* WARN, confidence medium, the
   Environment 2 row still "not run yet" (or its last result).
2. Press **Deploy to Ubuntu SIEM**. Say: "the rule is compiled safely,
   copied to the Wazuh manager, and three harmless files are dropped into
   the monitored folder: a match, a near-miss and a clean file."
3. After about a minute the Environment 2 box shows: match → alert after
   ~1–3 s, near-miss → no alert, clean → no alert, and the direct yara scan
   agrees each time. The row turns PASS; for the Remcos rule the
   confidence becomes **high** (it already had a verified IOC and 3 strong
   strings; the SIEM test was the missing real-environment test).
4. **Wazuh dashboard → Threat Hunting → Events**, filter
   `rule.groups:yara`. Open the newest alert: `rule.level` 12,
   `rule.description` "YARA rule Win_Remcos_Artifact matched
   /var/yara-test/…", `data.yara_rule`, `data.yara_sha256`,
   `agent.name`/`agent.id 000`. Point out that the near-miss and clean files
   raised only FIM alerts (filter `rule.id:100300 or rule.id:100301`).
5. (Optional) Terminal: `python siem/siem_test.py` → show the printed
   `summary.md` table for all three rules (LockBit 2.0, Remcos, AsyncRAT).
6. **Admin → Audit log**: the `rule_deploy` entry with the rule file,
   sha256, alert IDs and status.

## Screenshots to take

1. Rule Review: the Automated review panel with the Environment 2 box (per-file results) and confidence high.
2. Rule Review: the **Deploy to Ubuntu SIEM** button next to *Test in Kali analysis lab* / *Re-validate*.
3. Wazuh dashboard → **Threat Hunting → Events**, filter `rule.groups:yara`: the list of level-12 alerts.
4. One alert expanded (Document details): `rule.id 108001`, `rule.level 12`, `rule.groups yara`, `data.yara_rule`, `data.yara_scanned_file`, `data.yara_sha256`, `agent.id 000`.
5. Threat Hunting with `rule.id:100300 or rule.id:100301`: FIM alerts for the near-miss and clean files, no YARA alert.
6. `siem/out/<time>/summary.md` (results table and agreement).
7. Audit log: `rule_deploy` entry.
8. Optional: `sudo -n /usr/local/sbin/smartyara-siem status` in a terminal (services, deployed rules with sha256).

## Security

**Privilege boundary.** SmartYARA never logs in to the Ubuntu VM as root. It
uses the account `haziq` (key-only SSH, host checked against the lab subnet,
`LAB_ENABLED` / `LAB_ACCESS` switch). All root work goes through one helper,
`/usr/local/sbin/smartyara-siem`, which `haziq` may run without a password
for 9 fixed subcommands only (sudoers drop-in, no arguments, no `ALL`).

**Pinned configuration.** Wazuh runs `yara.sh`, decoders, rules and
`ossec.conf` commands as root, so installing them is the dangerous step. The
helper's `install-config` therefore accepts only this release's files:
`yara.sh` must match a SHA-256 embedded in the helper, and the decoder, rules
and `ossec.conf` must be the VM's original file (root-owned backup) plus
exactly the pinned SmartYARA blocks (each block compared by SHA-256, in the
expected order). The staged files are copied into a root-only folder first
and checked and installed from those copies; any mismatch is refused before
anything on disk changes. `apply.py --pin-helper` computes the hashes when a
new release is built and prints the helper's own SHA-256, which the VM owner
compares before installing it (`siem/SETUP.md`). Without this pinning,
anyone with haziq's SSH key could have staged their own `yara.sh` or an
`ossec.conf` command and gained root.

**Remaining trust.**
- `haziq` can still run the 9 fixed subcommands: at worst restart
  `wazuh-manager`, remove the SmartYARA configuration or re-install the
  pinned one, and read the Wazuh configuration, logs and the indexer's public
  root certificate.
- YARA rules (`sync-rules`) are **data**, not code: compiled with `yara`,
  `include` refused, at most 100 KB, regular files with safe names; YARA
  never executes a rule. A bad rule can cause false alerts or missed
  detections, not code execution.
- The indexer credentials are sent to `curl` on stdin over SSH and never
  appear on a command line.

**In production** the SIEM would not be changed through a sudo helper on the
manager: rules and configuration would be pushed through Wazuh's API
(centralised rule / decoder files and configuration, with RBAC) or by a
configuration-management tool (Ansible, Puppet, Salt) from reviewed, signed
commits, and SmartYARA would hold only an API role allowed to update rule
files.

## Where the code is

| Part | Location |
|---|---|
| Wazuh config, helper, active response | `siem/wazuh/` (setup: `siem/SETUP.md`) |
| Deploy / test logic | `backend/validation/ubuntu_siem.py` |
| API endpoint, storage | `backend/main.py` (`POST /rules/{id}/deploy`, `store_siem_test`) |
| Checklist row, confidence | `backend/validation/static_validation.py`, `backend/intel/confidence.py` |
| Command line | `siem/deploy_rules.py`, `siem/siem_test.py`, `siem/import_env1_rule.py` |
| UI | `frontend/lib/screens/automated_review_panel.dart`, `rule_review_screen.dart` |
| Windows endpoint: setup, scan script, rule export, demo files | `siem/windows/` (guide: `siem/windows/GUIDE.md`) |
| Tests of the Windows kit and its Wazuh rules | `backend/test_windows_endpoint.py` |
| Tests (SSH and indexer mocked) | `backend/test_phase3b.py` |
| Tests of the helper's pinned configuration (genuine and tampered files) | `backend/test_siem_helper.py` |
