<#
SmartYARA - prepare a Windows 11 VM ("Employee-PC") as a Wazuh endpoint.
Run in PowerShell AS ADMINISTRATOR, inside the VM (guide: siem/windows/GUIDE.md):

  powershell -ExecutionPolicy Bypass -File .\setup.ps1               # install (needs internet)
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Check        # show the state, change nothing
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 -UpdateRules  # copy the kit's rules again
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Undo         # remove the SmartYARA parts
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Undo -RemoveAgent   # and the Wazuh agent

Install: downloads from the official sites, checks every file BEFORE using it,
installs the Wazuh agent, YARA and the scan script, watches only C:\yara-test
in real time, and excludes only C:\yara-test from Microsoft Defender (Defender
stays on). It never turns Defender off and contains no password or key.
#>
param(
    [switch]$Check, [switch]$UpdateRules, [switch]$Undo, [switch]$RemoveAgent,
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Manager = '192.168.150.10',
    [ValidatePattern('^[A-Za-z0-9._-]{2,64}$')][string]$AgentName = 'Employee-PC'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'      # makes Invoke-WebRequest much faster

# Pinned downloads. The agent must not be newer than the manager (4.14.11).
$ManagerVersion = '4.14.11'
$AgentVersion   = '4.14.11'
$AgentUrl       = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$AgentVersion-1.msi"
# from https://packages.wazuh.com/4.x/checksums/wazuh/4.14.11/wazuh-agent-4.14.11-1.msi.sha512
$AgentSha512    = 'ef7416efc09b01267a9fbccb40b64512c57743aa1f7d41800148f61778b2c2757b44fbcc6ee8fe4ab1a4cb32a8fd31712f825f08b62d61ca56e490542072609e'
$YaraVersion    = '4.5.5'
$YaraUrl        = 'https://github.com/VirusTotal/yara/releases/download/v4.5.5/yara-4.5.5-2368-win64.zip'
# the SHA-256 digest GitHub publishes for this release file (yara64.exe is not signed)
$YaraSha256     = '352396c8a3d9b31b157a4820abd3b9347fc934a2314cdda8a4f566a5570163e4'
$VcUrl          = 'https://aka.ms/vs/17/release/vc_redist.x64.exe'   # signature checked

$WatchDir  = 'C:\yara-test'
$AgentDir  = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$BinDir    = Join-Path $AgentDir 'active-response\bin'
$YaraDir   = Join-Path $BinDir 'yara'
$RulesDir  = Join-Path $YaraDir 'rules'
$Conf      = Join-Path $AgentDir 'ossec.conf'
$ConfOrig  = Join-Path $AgentDir 'ossec.conf.before-smartyara'
$KitDir    = $PSScriptRoot
$Utf8      = New-Object System.Text.UTF8Encoding($false)

function Say([string]$Text) { Write-Host "[SmartYARA] $Text" }

# ---- checks ----------------------------------------------------------------
function Assert-Hash([string]$Path, [string]$Algorithm, [string]$Expected) {
    $got = (Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash
    if ($got -ne $Expected) {
        throw "$(Split-Path $Path -Leaf): the $Algorithm hash is not the published one. Not used."
    }
    Say "$(Split-Path $Path -Leaf): $Algorithm hash matches the published one"
}

function Assert-Signature([string]$Path, [string]$Organisation) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    $org = ''
    if ($sig.SignerCertificate) {
        # O=Microsoft Corporation  or  O="Wazuh, Inc"
        if ($sig.SignerCertificate.Subject -match '(?:^|, )O=(?:"([^"]+)"|([^,]+))') {
            $org = "$($Matches[1])$($Matches[2])"
        }
    }
    if ($sig.Status -ne 'Valid' -or $org -ne $Organisation) {
        throw "$(Split-Path $Path -Leaf): no valid signature from $Organisation ($($sig.Status)). Not used."
    }
    Say "$(Split-Path $Path -Leaf): signed by $Organisation"
}

function Assert-AgentVersion([string]$Version) {
    if ([version]$Version -gt [version]$ManagerVersion) {
        throw "Wazuh agent $Version is newer than the manager ($ManagerVersion). Not supported by Wazuh."
    }
}

function Assert-DefenderOn {
    $mp = Get-MpComputerStatus
    if (-not ($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled)) {
        throw 'Microsoft Defender real-time protection is off. Turn it on first, then run this again.'
    }
}

function Get-InstalledAgent {
    $keys = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'Wazuh Agent' } |
        Select-Object -First 1
}

# ---- ossec.conf --------------------------------------------------------------
function Get-SmartYaraConf([string]$Text) {
    # The agent's own ossec.conf with C:\yara-test as the ONLY real-time folder.
    # The default folders stay on their normal 12-hour schedule.
    $nl = if ($Text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $Text = [regex]::Replace($Text,
        '(?s)[ \t]*<!-- SMARTYARA BEGIN.*?<!-- SMARTYARA END -->[ \t]*\r?\n?', '')
    if ([regex]::Matches($Text, '</syscheck>').Count -ne 1) {
        throw 'ossec.conf does not have exactly one <syscheck> section; refusing to guess'
    }
    $Text = [regex]::Replace($Text, '<directories\b[^>]*>', {
        param($m) [regex]::Replace($m.Value, '\s+(realtime|whodata)="[^"]*"', '') })
    $block = @(
        '    <!-- SMARTYARA BEGIN: folder watched for YARA tests (Windows endpoint) -->',
        "    <directories realtime=`"yes`" check_all=`"yes`">$WatchDir</directories>",
        '    <!-- SMARTYARA END -->') -join $nl
    $at = $Text.LastIndexOf("`n", $Text.IndexOf('</syscheck>')) + 1
    $Text = $Text.Insert($at, $block + $nl)
    # the agent must send active-responses.log to the manager (the default does)
    if ($Text -notmatch '<location>\s*active-response\\active-responses\.log\s*</location>') {
        $log = @(
            '  <!-- SMARTYARA BEGIN: active response log -->',
            '  <localfile>',
            '    <location>active-response\active-responses.log</location>',
            '    <log_format>syslog</log_format>',
            '  </localfile>',
            '  <!-- SMARTYARA END -->') -join $nl
        $at = $Text.LastIndexOf('</ossec_config>')
        if ($at -lt 0) { throw 'ossec.conf has no </ossec_config>' }
        $Text = $Text.Insert($at, $log + $nl)
    }
    return $Text
}

# ---- install steps -------------------------------------------------------------
function Install-VcRuntime([string]$Tmp) {
    # yara64.exe needs VCRUNTIME140.dll (Wazuh's guide installs this as well)
    $rt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' -ErrorAction SilentlyContinue
    if ($rt -and $rt.Installed -eq 1) { Say 'Visual C++ runtime: already installed'; return }
    $exe = Join-Path $Tmp 'vc_redist.x64.exe'
    Invoke-WebRequest -UseBasicParsing -Uri $VcUrl -OutFile $exe
    Assert-Signature $exe 'Microsoft Corporation'
    $p = Start-Process -FilePath $exe -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
    if ($p.ExitCode -notin 0, 1638, 3010) { throw "Visual C++ runtime setup failed (code $($p.ExitCode))" }
    Say 'Visual C++ runtime: installed'
}

function Install-Agent([string]$Tmp) {
    Assert-AgentVersion $AgentVersion
    $have = Get-InstalledAgent
    if ($have) {
        Assert-AgentVersion $have.DisplayVersion
        Say "Wazuh agent $($have.DisplayVersion): already installed"
    } else {
        $msi = Join-Path $Tmp "wazuh-agent-$AgentVersion-1.msi"
        Invoke-WebRequest -UseBasicParsing -Uri $AgentUrl -OutFile $msi
        Assert-Hash $msi 'SHA512' $AgentSha512
        Assert-Signature $msi 'Wazuh, Inc'
        $log = Join-Path $env:TEMP 'wazuh-agent-install.log'
        $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -Wait -PassThru -ArgumentList @(
            '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"",
            "WAZUH_MANAGER=`"$Manager`"", "WAZUH_AGENT_NAME=`"$AgentName`"")
        if ($p.ExitCode -notin 0, 3010) { throw "Wazuh agent setup failed (code $($p.ExitCode)); see $log" }
        Say "Wazuh agent ${AgentVersion}: installed as $AgentName, manager $Manager"
    }
    $text = [IO.File]::ReadAllText($Conf)
    if ($text -notmatch "<address>\s*$([regex]::Escape($Manager))\s*</address>") {
        throw "ossec.conf does not point to the manager $Manager; check $Conf"
    }
}

function Install-YaraFiles([string]$Tmp) {
    $zip = Join-Path $Tmp 'yara.zip'
    Invoke-WebRequest -UseBasicParsing -Uri $YaraUrl -OutFile $zip
    Assert-Hash $zip 'SHA256' $YaraSha256
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $Tmp 'yara') -Force
    New-Item -ItemType Directory -Force -Path $RulesDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $Tmp 'yara\yara64.exe') -Destination $YaraDir -Force
    $v = (& (Join-Path $YaraDir 'yara64.exe') --version) -join ''
    if ($v.Trim() -ne $YaraVersion) { throw "yara64.exe does not run or has the wrong version ('$v')" }
    Copy-Item -LiteralPath (Join-Path $KitDir 'smartyara-scan.ps1') -Destination $YaraDir -Force
    Copy-Item -LiteralPath (Join-Path $KitDir 'yara.bat') -Destination $BinDir -Force
    # files copied from another PC may carry the "downloaded" mark
    Unblock-File -LiteralPath (Join-Path $YaraDir 'smartyara-scan.ps1'), (Join-Path $BinDir 'yara.bat')
    Say "YARA $YaraVersion and the scan script: installed"
}

function Update-YaraRules {
    # the installed rules become exactly the kit's rules\*.yar
    $src = Join-Path $KitDir 'rules'
    $rules = @(Get-ChildItem -Path $src -Filter '*.yar' -File -ErrorAction SilentlyContinue)
    if (-not $rules) { throw "No .yar file in $src. Run siem\windows\export_rule.py on the SmartYARA PC first." }
    $yara = Join-Path $YaraDir 'yara64.exe'
    foreach ($r in $rules) {
        if ($r.Name -notmatch '^[A-Za-z0-9_.-]{1,120}\.yar$') { throw "Bad rule file name: $($r.Name)" }
        if ([IO.File]::ReadAllText($r.FullName) -match '(^|[\s;}])include\s*"') {
            throw "$($r.Name) has an include directive; refused"
        }
        # compile check: scan a small system file; a broken rule gives an error code
        $p = Start-Process -FilePath $yara -NoNewWindow -Wait -PassThru -ArgumentList @(
            '-w', "`"$($r.FullName)`"", "`"$env:SystemRoot\win.ini`"")
        if ($p.ExitCode -ne 0) { throw "$($r.Name) does not compile" }
    }
    Get-ChildItem -Path $RulesDir -Filter '*.yar' -File | Remove-Item -Force
    foreach ($r in $rules) {
        Copy-Item -LiteralPath $r.FullName -Destination $RulesDir -Force
        Say "rule installed: $($r.Name) sha256 $((Get-FileHash -LiteralPath $r.FullName).Hash.ToLower())"
    }
}

function Set-AgentConf {
    if (-not (Test-Path -LiteralPath $ConfOrig)) { Copy-Item -LiteralPath $Conf -Destination $ConfOrig }
    $new = Get-SmartYaraConf ([IO.File]::ReadAllText($Conf))
    [IO.File]::WriteAllText($Conf, $new, $Utf8)
    Say "ossec.conf: $WatchDir is the only real-time folder (original kept: $(Split-Path $ConfOrig -Leaf))"
}

# ---- commands --------------------------------------------------------------------
function Invoke-Install {
    Assert-DefenderOn
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $tmp = Join-Path $env:TEMP ('smartyara-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Install-VcRuntime $tmp
        Install-Agent $tmp
        # not started until the VM is on the host-only network
        Stop-Service -Name WazuhSvc -ErrorAction SilentlyContinue
        Install-YaraFiles $tmp
        Update-YaraRules
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Force -Path $WatchDir | Out-Null   # must exist before the agent starts
    Set-AgentConf
    Add-MpPreference -ExclusionPath $WatchDir
    Assert-DefenderOn
    Say "Microsoft Defender: on; $WatchDir excluded"
    Say 'Done. Next: switch the VM to host-only with the fixed IP, then: Start-Service WazuhSvc'
}

function Invoke-Check {
    $have = Get-InstalledAgent
    Say "Wazuh agent: $(if ($have) { $have.DisplayVersion } else { 'not installed' })"
    $svc = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
    Say "service WazuhSvc: $(if ($svc) { $svc.Status } else { 'missing' })"
    $state = Join-Path $AgentDir 'wazuh-agent.state'
    if (Test-Path -LiteralPath $state) {
        Say "manager connection: $((Select-String -LiteralPath $state -Pattern '^status=').Line)"
    }
    $log = Join-Path $AgentDir 'ossec.log'
    if (Test-Path -LiteralPath $log) {
        $lines = Select-String -LiteralPath $log -Pattern 'Connected to the server|real.?time|scan (started|ended)|ERROR' |
            Select-Object -Last 12
        Say 'last agent log lines:'
        $lines | ForEach-Object { Write-Host "    $($_.Line)" }
    }
    Say "scan script: $(if (Test-Path -LiteralPath (Join-Path $BinDir 'yara.bat')) { 'installed' } else { 'missing' })"
    Get-ChildItem -Path $RulesDir -Filter '*.yar' -File -ErrorAction SilentlyContinue |
        ForEach-Object { Say "rule: $($_.Name) sha256 $((Get-FileHash -LiteralPath $_.FullName).Hash.ToLower())" }
    $mp = Get-MpComputerStatus
    Say "Defender real-time protection: $($mp.RealTimeProtectionEnabled)"
    Say "Defender excluded folders: $((Get-MpPreference).ExclusionPath -join ', ')"
    $yaraLog = Join-Path $AgentDir 'active-response\active-responses.log'
    if (Test-Path -LiteralPath $yaraLog) {
        Say 'last scan results:'
        Select-String -LiteralPath $yaraLog -Pattern '^wazuh-yara:' | Select-Object -Last 5 |
            ForEach-Object { Write-Host "    $($_.Line)" }
    }
}

function Invoke-Undo {
    $svc = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
    $running = $svc -and $svc.Status -eq 'Running'
    if ($running) { Stop-Service -Name WazuhSvc }
    if (Test-Path -LiteralPath $ConfOrig) { Move-Item -LiteralPath $ConfOrig -Destination $Conf -Force }
    foreach ($p in (Join-Path $BinDir 'yara.bat'), $YaraDir) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
    }
    Remove-MpPreference -ExclusionPath $WatchDir -ErrorAction SilentlyContinue
    Say 'scan script, YARA, rules and the Defender exclusion: removed; ossec.conf: original restored'
    if (Test-Path -LiteralPath $WatchDir) {
        if (Get-ChildItem -LiteralPath $WatchDir -Force) { Say "$WatchDir still has files; delete it yourself" }
        else { Remove-Item -LiteralPath $WatchDir; Say "${WatchDir}: removed" }
    }
    if ($RemoveAgent) {
        $have = Get-InstalledAgent
        if ($have) {
            $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -Wait -PassThru -ArgumentList @(
                '/x', $have.PSChildName, '/qn', '/norestart')
            if ($p.ExitCode -notin 0, 3010) { throw "removing the Wazuh agent failed (code $($p.ExitCode))" }
            Say 'Wazuh agent: removed'
        }
    } elseif ($running) { Start-Service -Name WazuhSvc }
}

if ($MyInvocation.InvocationName -ne '.') {      # dot-sourced by the tests: functions only
    $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this in PowerShell as administrator.'
    }
    if ($Check) { Invoke-Check }
    elseif ($UpdateRules) { Update-YaraRules }
    elseif ($Undo) { Invoke-Undo }
    else { Invoke-Install }
}
