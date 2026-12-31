@echo off
rem SmartYARA - Windows endpoint: YARA active response (started by the Wazuh agent).
rem The agent sends the alert as one JSON line on stdin; the script reads it.
rem It only starts the fixed scan script next to it: no path comes from the alert.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "%~dp0yara\smartyara-scan.ps1"
exit /b 0
