# SmartYARA - Windows endpoint: YARA scan of one new or changed file.
#
# Adapted from Wazuh's guide "Detecting malware using YARA integration"
# (Windows endpoint, yara.bat). The Wazuh agent starts yara.bat, which starts
# this script, for the FIM alerts 100303/100304 (file changed/added in
# C:\yara-test) and sends the alert as one JSON line on stdin.
#
# It READS files only. The scanned file is opened for reading, hashed and
# given to yara64.exe as a file to scan; it is never started or changed.
# Only regular files inside C:\yara-test are scanned (no links out of it).
#
# Log line (the decoder in siem/wazuh/local_decoder.xml, same as on Ubuntu):
#   wazuh-yara: INFO - Scan result: <yara rule> <file> sha256=<hash>
#
# The parameters exist for the tests; yara.bat passes none.
param([string]$WatchDir, [string]$YaraExe, [string]$RulesDir, [string]$LogFile)

$ErrorActionPreference = 'Stop'
if (-not $WatchDir) { $WatchDir = 'C:\yara-test' }
if (-not $YaraExe)  { $YaraExe  = Join-Path $PSScriptRoot 'yara64.exe' }
if (-not $RulesDir) { $RulesDir = Join-Path $PSScriptRoot 'rules' }
if (-not $LogFile)  { $LogFile  = Join-Path $PSScriptRoot '..\..\active-responses.log' }
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-ScanLog([string]$Text) {
    # one line; the agent reads this file at the same time, so share it and retry
    $line = 'wazuh-yara: ' + ($Text -replace '\s+', ' ').Trim() + "`r`n"
    $bytes = $Utf8.GetBytes($line)
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $out = New-Object IO.FileStream($LogFile, [IO.FileMode]::Append,
                [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
            try { $out.Write($bytes, 0, $bytes.Length) } finally { $out.Dispose() }
            return
        } catch [IO.IOException] { Start-Sleep -Milliseconds 100 }
    }
}

function Test-InsideWatchDir([string]$Path) {
    # a normal path below the watched folder: no "..", no alternate data stream
    $root = [IO.Path]::GetFullPath($WatchDir).TrimEnd('\') + '\'
    if ($Path.Length -le $root.Length -or $Path.Substring(2).Contains(':')) { return $false }
    if ([IO.Path]::GetFullPath($Path) -ne $Path) { return $false }
    return $Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)
}

function Test-HasLink([string]$Path) {
    # a link (symlink/junction) in the path could lead out of the folder
    $root = [IO.Path]::GetFullPath($WatchDir).TrimEnd('\')
    $p = $Path
    while ($p -and $p.Length -ge $root.Length) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { return $true }
        $p = [IO.Path]::GetDirectoryName($p)
    }
    return $false
}

function Invoke-Yara([string]$RuleFile, [string]$Target) {
    # neither path can contain a double quote (Windows forbids it in names)
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $YaraExe
    $psi.Arguments = '-w --timeout=30 "{0}" "{1}"' -f $RuleFile, $Target
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(60000)) {
        $proc.Kill()
        return @{ Code = -1; Out = ''; Err = 'timeout' }
    }
    return @{ Code = $proc.ExitCode; Out = $stdout.Result; Err = $stderr.Result }
}

function Invoke-Scan {
    # exactly one line: the agent keeps stdin open until this script ends
    $reader = New-Object IO.StreamReader([Console]::OpenStandardInput(), $Utf8)
    $json = $reader.ReadLine()
    if (-not $json) { return }
    try { $msg = $json | ConvertFrom-Json } catch {
        Write-ScanLog 'ERROR - The alert from Wazuh is not valid JSON'; return
    }
    if ($msg.command -ne 'add') { return }
    $file = [string]$msg.parameters.alert.syscheck.path
    if (-not $file -or -not (Test-InsideWatchDir $file)) { return }
    # the file may already be gone, or be a folder
    if (-not [IO.File]::Exists($file)) { return }
    if ($file -match '\s') { Write-ScanLog 'ERROR - Skipped a file name with spaces'; return }

    # wait until the copy is finished: same size for 1 s and nobody writing
    # (at most about 10 s). Holding it open without write sharing means the
    # hashed content is the scanned content.
    $stream = $null
    $size = -1
    for ($i = 0; $i -lt 10 -and -not $stream; $i++) {
        $before = $size
        if (-not [IO.File]::Exists($file)) { return }
        $size = (New-Object IO.FileInfo($file)).Length
        if ($size -eq $before) {
            try {
                $stream = New-Object IO.FileStream($file, [IO.FileMode]::Open,
                    [IO.FileAccess]::Read, [IO.FileShare]::Read)
            } catch [IO.IOException] { } catch [UnauthorizedAccessException] { }
        }
        if (-not $stream) { Start-Sleep -Seconds 1 }
    }
    if (-not $stream) { Write-ScanLog "ERROR - Could not open $file for reading"; return }
    try {
        if (Test-HasLink $file) { Write-ScanLog 'ERROR - Skipped a link'; return }
        $sha = [Security.Cryptography.SHA256]::Create()
        $hash = ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-').ToLower()
        $ruleFiles = @(Get-ChildItem -LiteralPath $RulesDir -Filter '*.yar' -File)
        if (-not $ruleFiles) { Write-ScanLog 'ERROR - No YARA rule is installed'; return }
        foreach ($rule in $ruleFiles) {
            if ([IO.File]::ReadAllText($rule.FullName) -match '(^|[\s;}])include\s*"') {
                Write-ScanLog "ERROR - Skipped $($rule.Name): include directives are not allowed"
                continue
            }
            $r = Invoke-Yara $rule.FullName $file
            if ($r.Code -ne 0) {
                $why = $r.Err.Substring(0, [Math]::Min(200, $r.Err.Length))
                Write-ScanLog "ERROR - YARA failed on $($rule.Name): $why"
                continue
            }
            foreach ($line in ($r.Out -split '\r?\n')) {
                $name = ($line -split ' ')[0]
                if ($name) { Write-ScanLog "INFO - Scan result: $name $file sha256=$hash" }
            }
        }
    } finally { $stream.Dispose() }
}

try { Invoke-Scan } catch { Write-ScanLog "ERROR - Scan script: $($_.Exception.Message)" }
exit 0
