# Windows endpoint "Employee-PC": setup guide

A Windows 11 VM joins the SIEM demo as an employee's computer. When a file
appears in `C:\yara-test`, the Wazuh agent scans it with an approved SmartYARA
rule, and a match becomes the same **level 12** alert (rule 108001) as on
Ubuntu. Based on Wazuh's guide
[Detecting malware using YARA integration](https://documentation.wazuh.com/4.14/proof-of-concept-guide/detect-malware-yara-integration.html)
(Windows endpoint). The Ubuntu-only demo keeps working without this VM.

| | |
|---|---|
| VM | Windows 11, agent name `Employee-PC`, `192.168.150.40`, host-only |
| Manager | Wazuh 4.14.11 on `192.168.150.10` |
| Agent / YARA | Wazuh agent 4.14.11, YARA 4.5.5 (the version on Ubuntu) |
| Watched in real time | only `C:\yara-test` |

**Never put real malware on this VM.** The demo files are harmless.

## 1. Prepare the kit (your PC, repository root)

```powershell
python siem/windows/export_rule.py --rule-id 28        # the approved LockBit rule
python siem/windows/make_demo_files.py --rule-id 28    # demo_match.bin and demo_normal.bin
```

The kit is the folder `siem/windows/kit` (the rule and the demo files are not in git).

## 2. Update the manager (once)

1. Take a snapshot of the Ubuntu VM.
2. On your PC, repository root:

```powershell
python siem/wazuh/apply.py --pin-helper     # prints the helper's SHA-256
scp -i $HOME\.ssh\smartyara_kali siem/wazuh/smartyara-siem haziq@192.168.150.10:smartyara-siem
ssh -i $HOME\.ssh\smartyara_kali haziq@192.168.150.10
```

3. On the Ubuntu VM:

```bash
sha256sum ~/smartyara-siem      # must be the SHA-256 printed above; if not, stop
sudo install -o root -g root -m 0755 ~/smartyara-siem /usr/local/sbin/smartyara-siem
sha256sum /usr/local/sbin/smartyara-siem                # the same value
sudo -n /usr/local/sbin/smartyara-siem status
exit
```

4. On your PC:

```powershell
python siem/wazuh/apply.py --dry-run    # should add only the Windows rules, command and response
python siem/wazuh/apply.py              # installs it and restarts the manager
python siem/siem_test.py                # the Ubuntu demo must still pass
```

## 3. Install (VM on NAT, with internet)

1. VMware → VM Settings → Network Adapter → **NAT**.
2. Let Windows Update finish. Leave Microsoft Defender **on**.
3. Copy the `kit` folder to the VM, for example to `C:\kit`.
4. Open PowerShell **as administrator**:

```powershell
cd C:\kit
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

The script checks each download before using it: the agent's published
SHA-512 and Wazuh's signature, YARA's published SHA-256 (YARA is not signed),
and Microsoft's signature on the Visual C++ runtime that YARA needs. If a
check fails, it stops.

It must end with `Done`. The agent is not started yet.

## 4. Switch to host-only with the fixed IP

1. VMware → VM Settings → Network Adapter → **Host-only** (the same virtual
   network as the Ubuntu VM, `192.168.150.0/24`).
2. In the administrator PowerShell in the VM:

```powershell
Get-NetAdapter                       # note the name, usually Ethernet0
$nic = 'Ethernet0'
Set-NetIPInterface -InterfaceAlias $nic -Dhcp Disabled
New-NetIPAddress -InterfaceAlias $nic -IPAddress 192.168.150.40 -PrefixLength 24
Test-NetConnection 192.168.150.10 -Port 1514    # TcpTestSucceeded : True
Test-NetConnection 192.168.150.10 -Port 1515    # TcpTestSucceeded : True
```

There is no gateway or DNS on purpose: this network has no internet.

## 5. Connect the agent

```powershell
Restart-Service WazuhSvc
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Check
```

The agent registers itself with the manager (no password or key to copy).
Wait until `-Check` shows both:

- `status='connected'`
- `File integrity monitoring scan ended` **after the last start**. The first
  scan can take several minutes; files dropped before it ends may raise no alert.

On the dashboard (`https://192.168.150.10`), **Employee-PC** is **Active**.
Take a VM snapshot now.

## 6. Test

```powershell
Copy-Item C:\kit\demo-files\demo_normal.bin C:\yara-test\
Copy-Item C:\kit\demo-files\demo_match.bin  C:\yara-test\
```

Dashboard → **Threat Hunting → Events**, filter `agent.name:Employee-PC`:

| File | Expected |
|---|---|
| `demo_normal.bin` | file alert 100304 (level 7) only |
| `demo_match.bin` | file alert 100304, then YARA alerts **108001 (level 12)** with the rule name, file and SHA-256 |

The LockBit export contains two rules and the demo file matches both, so
expect **two** level 12 alerts. If Windows also reports the copy as
"modified" (100303), the scan runs again and the alerts repeat.

To repeat the demo: `Remove-Item C:\yara-test\*`, then copy the files again.

To use another approved rule: export it (step 1), copy the `kit` folder to the
VM again and run `setup.ps1 -UpdateRules`. No restart is needed.

## 7. Undo

In the VM, as administrator:

```powershell
Remove-Item C:\yara-test\*
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Undo                # keep the agent
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Undo -RemoveAgent   # or remove it too
```

This restores the agent's original `ossec.conf` and removes the scan script,
YARA, the rules and the Defender exclusion. The Visual C++ runtime stays;
remove it in Windows Settings if you want.

Back to automatic IP:

```powershell
Remove-NetIPAddress -InterfaceAlias $nic -IPAddress 192.168.150.40 -Confirm:$false
Set-NetIPInterface -InterfaceAlias $nic -Dhcp Enabled
```

On the manager, remove the old agent entry with
`sudo /var/ossec/bin/manage_agents` (option R). The two Windows rules do
nothing without a Windows agent, so they can stay. To remove them as well, go
back to the snapshot from step 2. `apply.py --undo` would also remove the Ubuntu demo.

## If something is wrong

| Problem | Check |
|---|---|
| `Defender real-time protection is off` | Turn it on in Windows Security, then run the script again |
| Port 1514 or 1515 fails | Same VMware network as Ubuntu? On Ubuntu: `sudo ufw status` |
| Agent not connected | `-Check` shows the agent's errors. An old `Employee-PC` entry on the manager can block registration: remove it, then `Restart-Service WazuhSvc` |
| No file alert | Wait for `scan ended` (step 5) |
| File alert, no YARA alert | `-Check` → "last scan results". Nothing there: is step 2 done? Then `Restart-Service WazuhSvc` |
| `ERROR - Skipped a file name with spaces` | Rename the file without spaces |
| Defender removes the rule or a demo file | Note the message. Do not turn Defender off or add another exclusion |

## Safety

- The scan script only opens files for reading; it never starts them, and it ignores links and anything outside `C:\yara-test`.
- Defender stays on. Anything in `C:\yara-test` is not checked by Defender, so use that folder only for the demo.
- The kit and the repository hold no password, key or agent key. The agent's key is created on the VM (`client.keys`); don't copy it into the repository.
- Registration without a password is Wazuh's default. It is acceptable on this closed host-only network, not in production.
