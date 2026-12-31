# Environment 2: Ubuntu SIEM (Wazuh) — setup

This folder connects SmartYARA to a real SIEM. Approved YARA rules are
deployed to a Wazuh manager, and a YARA match on a file in a monitored folder
becomes a Wazuh alert. The design follows Wazuh's official proof of concept,
**"Detecting malware using YARA integration"** (Linux endpoint part):
<https://documentation.wazuh.com/current/proof-of-concept-guide/detect-malware-yara-integration.html>

Windows endpoint (optional, Windows 11 VM `Employee-PC`): [windows/GUIDE.md](windows/GUIDE.md).

Architecture, data flow and the demo script: [../docs/siem-architecture.md](../docs/siem-architecture.md).

## The lab

| | |
|---|---|
| VM | Ubuntu 26.04, `192.168.150.10`, host-only network `192.168.150.0/24`, no internet |
| Wazuh | 4.14.11 all-in-one (manager + indexer + dashboard); it monitors itself (agent `000`) |
| YARA | 4.5.5 at `/usr/bin/yara` |
| Access | SSH key-only as `haziq`; root work only through one helper with fixed subcommands |
| Optional | Kali `192.168.150.30` as the source of real samples (`--real-samples`) |

## Files

| File | Installed as | Purpose |
|---|---|---|
| `wazuh/smartyara-siem` | `/usr/local/sbin/smartyara-siem` (root, 0755) | Root helper: `status`, `show-config`, `install-config`, `undo-config`, `sync-rules`, `restart`, `test-config`, `logs`, `root-ca`. Fixed paths, no arguments |
| `wazuh/smartyara-siem.sudoers` | `/etc/sudoers.d/smartyara-siem` (0440) | Lets `haziq` run exactly those subcommands without a password. No `ALL` |
| `wazuh/yara.sh` | `/var/ossec/active-response/bin/yara.sh` (root:wazuh 0750) | The active response: scans a new/changed file in `/var/yara-test/` with every rule in `/var/ossec/etc/yara/rules/smartyara/` |
| `wazuh/local_decoder.xml` | block in `/var/ossec/etc/decoders/local_decoder.xml` | Decodes `wazuh-yara:` lines: `yara_rule`, `yara_scanned_file`, `yara_sha256` |
| `wazuh/local_rules.xml` | block in `/var/ossec/etc/rules/local_rules.xml` | 100300/100301: FIM changed/added in `/var/yara-test/` (level 7); 100303/100304: the same for `C:\yara-test` on the Windows endpoint; **108001: YARA match, level 12, group `yara`**; 108002: YARA error (level 5) |
| `wazuh/apply.py` | – | Applies the configuration over SSH (`--dry-run`, `--verify`, `--undo`) |
| `deploy_rules.py` | – | Deploys approved rules (from SmartYARA or a `.yar` file); `--dry-run`, `--remove`, `--list` |
| `siem_test.py` | – | Drops harmless test files, reads the alerts, writes CSV + `summary.md` |
| `import_env1_rule.py` | – | Brings a rule from the Environment 1 evaluation into SmartYARA through the app's endpoints (upload, static validation, optional approve) |

## 1. One-time root setup (by you, on the VM)

```bash
# copy the two files to the VM first, then:
sudo install -o root -g root -m 0755 smartyara-siem /usr/local/sbin/smartyara-siem
sudo install -o root -g root -m 0440 smartyara-siem.sudoers /etc/sudoers.d/smartyara-siem
sudo visudo -cf /etc/sudoers.d/smartyara-siem
sha256sum /usr/local/sbin/smartyara-siem          # compare with the repository file
sudo -n /usr/local/sbin/smartyara-siem status     # must work without a password
```

Take a VM snapshot before step 2 (we used `before-smartyara-config`).

### Updating the helper (a new release)

The helper carries the SHA-256 hashes of this release's configuration (see
**Security** below), so it is updated whenever `yara.sh`, the decoder, the
rules or the `ossec.conf` blocks change:

```powershell
python siem/wazuh/apply.py --pin-helper   # writes the hashes, prints the helper's SHA-256
```

Then copy `siem/wazuh/smartyara-siem` to the VM (LF line endings, as in git),
check its hash against the one printed and install it:

```bash
sha256sum ~/smartyara-siem                 # must equal the printed SHA-256
sudo install -o root -g root -m 0755 ~/smartyara-siem /usr/local/sbin/smartyara-siem
sha256sum /usr/local/sbin/smartyara-siem   # same value
sudo -n /usr/local/sbin/smartyara-siem status
```

`apply.py` compares the installed helper's hash with the repository's before
staging anything and stops if they differ (the old helper would install, the
new one would refuse, so they must match).

## Security

**The problem this addresses.** Wazuh runs `yara.sh`, the decoders, the rules
and the commands in `ossec.conf` as root. The first helper installed whatever
`haziq` staged in `~/smartyara-stage/config/`, so anyone with haziq's SSH key
could get passwordless root on the SIEM VM.

**Pinned configuration (current helper).** `install-config` accepts only this
release's files and changes nothing otherwise:

- `yara.sh` must match `PIN_YARA_SH` (its SHA-256);
- `local_decoder.xml`, `local_rules.xml` and `ossec.conf` must be **the
  original file** (the root-owned backup `*.orig` taken at the first install,
  or the live file before that) **plus exactly the pinned SmartYARA blocks**:
  one decoder block, one rules block, and in `ossec.conf` the FIM block
  followed by the active-response block (with or without its `<localfile>`),
  each compared by SHA-256. Anything else (an extra `<command>`, a changed
  `<executable>`, another rule, a missing or duplicated block, an edited
  original line) is refused;
- the staged files are first copied into a root-only folder (`/run/...`), and
  checked and installed from those copies, so they can't be swapped between
  the check and the install. All checks run before the backup or any install
  step. The check is a small Python script embedded in the helper
  (`python3 -I`), the same code `backend/test_siem_helper.py` runs on genuine
  and tampered files.

**What `haziq` can still do (remaining trust):**

- run the 9 fixed subcommands without a password: `status`, `show-config`,
  `install-config`, `undo-config`, `sync-rules`, `restart`, `test-config`,
  `logs`, `root-ca`. They take no arguments; the worst outcomes are a
  restart of `wazuh-manager`, removing the SmartYARA configuration
  (`undo-config`) or re-installing the pinned one, and reading the Wazuh
  configuration and logs;
- deploy YARA rules (`sync-rules`). Rules are data, not code: each file must
  compile with `yara`, contain no `include`, be at most 100 KB, be a regular
  file with a safe name, and is scanned by `yara.sh` (YARA never executes a
  rule). A bad rule can at worst cause false alerts or missed detections;
- read the indexer's public root certificate (`root-ca`).

**In production** this would not be done with a sudo helper on the manager:
rules and configuration would go through Wazuh's own API (centralised
configuration and rule / decoder files managed by the manager, with RBAC) or
a configuration-management tool (Ansible, Puppet, Salt) pushing reviewed,
signed changes from version control, with the SmartYARA service holding only
an API role that can update rule files.

## 2. Apply the Wazuh configuration (from Windows, repository root)

```powershell
python siem/wazuh/apply.py --dry-run   # prints the diffs, changes nothing
python siem/wazuh/apply.py             # stage -> install-config -> restart -> verify
```

What it applied on the VM:

1. `ossec.conf`, inside `<syscheck>`:
   `<directories realtime="yes" check_all="yes">/var/yara-test</directories>`
2. `ossec.conf`: the `<command>` `yara_linux` (`yara.sh`, `timeout_allowed no`) and an
   `<active-response>` with `location local` for rules `100300,100301`; the same
   for `yara_windows` (`yara.bat`) and rules `100303,100304`. `local` means the
   script runs on the computer that raised the alert, so Ubuntu never runs `yara.bat`.
   `active-responses.log` is already read by Wazuh by default, so no
   `<localfile>` was needed (the script adds one only if it is missing).
3. The decoder and rules blocks above, between `<!-- SMARTYARA BEGIN ... -->`
   and `<!-- SMARTYARA END -->` markers (running it again replaces them).
4. `yara.sh`, the folders `/var/ossec/etc/yara/rules/smartyara/` (root:wazuh 0750)
   and `/var/yara-test/` (haziq, 0750).
5. Originals are saved once as `*.orig` in `/var/ossec/etc/smartyara-backup/`;
   `wazuh-analysisd -t` must pass, otherwise the originals are restored at once.

## 3. Deploy rules and test

```powershell
python siem/deploy_rules.py --rule-id 28 --rule-id 35 --rule-id 36 --dry-run
python siem/deploy_rules.py --rule-id 28 --rule-id 35 --rule-id 36
python siem/deploy_rules.py --list
python siem/siem_test.py                     # every deployed SmartYARA rule
python siem/siem_test.py --rule-id 35        # one rule
```

Or in the app: Rule Review of an approved rule → **Deploy to Ubuntu SIEM**.

Rules are compiled with `yara_safe` (includes off) and refused if they contain
an `include`; the helper checks again (`yara -w` compile, no include, ≤100 KB,
safe file name), writes atomically, and keeps the rules folder equal to the
staged set. A manifest (rule id, version, sha256, time) is kept in
`~/smartyara-stage/manifest.json`. YARA reads the folder on every scan, so
deploying needs no restart.

## Verify

```powershell
python siem/wazuh/apply.py --verify
```

On the VM:

```bash
sudo -n /usr/local/sbin/smartyara-siem status       # services, blocks, rules + sha256
sudo -n /usr/local/sbin/smartyara-siem logs         # ossec.log + active-responses.log tails
```

`ossec.log` must show `Directory set for real time monitoring: '/var/yara-test'`
and `Real-time file integrity monitoring started`. In the dashboard:
**Threat Hunting → Events**, filter `rule.groups:yara`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| No FIM alert for a dropped file | `realtime` needs the folder to exist before the manager starts: `smartyara-siem restart` |
| FIM alert but no YARA alert | `smartyara-siem logs`: `wazuh-yara: ERROR` lines (rule skipped, yara error). Check `jq` is installed (`yara.sh` needs it) |
| YARA alert only in `active-responses.log` | the decoder/rules blocks are missing: `apply.py --verify`, then re-run `apply.py` |
| Indexer query fails from Windows | the all-in-one indexer listens on `127.0.0.1:9200` only; keep `WAZUH_INDEXER_VIA=ssh` (default) |
| `sudo: a password is required` | the sudoers drop-in is missing or the subcommand is not in it |
| Content-updater / vulnerability-feed errors in `ossec.log` | the VM has no internet; harmless for this lab |
| `siem_test.py` hangs | fixed: SSH calls always send EOF on stdin. If you still have the first helper version, reinstall it (step 1) |

## Undo

```powershell
python siem/deploy_rules.py --remove-rule-id 28 --remove-rule-id 35 --remove-rule-id 36
python siem/wazuh/apply.py --undo     # restores the *.orig files, removes yara.sh,
                                      # the rules folder and /var/yara-test, restarts
```

Then, on the VM, remove the helper if you want: `sudo rm /etc/sudoers.d/smartyara-siem
/usr/local/sbin/smartyara-siem`. Or revert to the snapshot `before-smartyara-config`.

## Real samples (optional)

`siem_test.py --real-samples N` adds N samples of the rule's target family and up
to N of other families from the labelled dataset on Kali (Environment 1). Safety:

- The password zip moves **Kali → Ubuntu directly** over the host-only network
  (`scp` run on Kali with a lab-only key), never through the Windows host.
- It is extracted only into `/var/yara-test/` for the test (hash checked),
  **never executed** (YARA only reads it), and the zip and the file are deleted
  right after. The subnet check runs for both VMs before every sample.
- Reports show real samples by family only; no sample hashes are written to
  `summary.md`/`results.csv`.

One-time setup (by you): on Kali `ssh-keygen -t ed25519 -f ~/.ssh/smartyara_siem -N ""`,
add the `.pub` to `~haziq/.ssh/authorized_keys` on Ubuntu, and connect once from
Kali to accept the host key (`StrictHostKeyChecking=yes` is used).

## What differs from the Wazuh PoC

- YARA is at `/usr/bin/yara` (Ubuntu package), not `/usr/local/bin/yara` (built from source in the PoC).
- The PoC passes the rules path through `<extra_args>`; here the paths are fixed in `yara.sh`,
  and each SmartYARA rule file is scanned separately so one broken file can't hide the others.
- The PoC monitors `/tmp/yara/malware`; here `/var/yara-test/` with a narrow FIM rule (100300/100301).
- The log line also carries the file's SHA-256 (decoded as `yara_sha256`).
- The indexer only listens on `127.0.0.1` in the all-in-one install, so SmartYARA queries it
  over SSH from the VM (`curl`, TLS verified against the Wazuh root CA, credentials on stdin).
- `sudo` on Ubuntu 26.04 is `sudo-rs`; the drop-in uses plain syntax that both accept.
