#!/bin/bash
# SmartYARA - Environment 2: Ubuntu SIEM (Wazuh) - YARA active response.
#
# Adapted from Wazuh's proof of concept "Detecting malware using YARA
# integration" (Linux endpoint), https://documentation.wazuh.com/current/
# proof-of-concept-guide/detect-malware-yara-integration.html
# Differences: paths fixed here instead of extra_args; every SmartYARA rule
# file is scanned separately (one bad file can't hide the others); rule files
# with an include directive are skipped; only regular files inside the
# monitored folder are scanned; the file's SHA-256 is logged; files are
# never executed (YARA only reads them).
#
# Wazuh runs it (as root) for FIM alerts 100300/100301 (file added/changed in
# /var/yara-test/) and passes the alert as JSON on stdin.

LOG_FILE="/var/ossec/logs/active-responses.log"
YARA="/usr/bin/yara"
RULES_DIR="/var/ossec/etc/yara/rules/smartyara"
WATCH_DIR="/var/yara-test/"

log() { echo "wazuh-yara: $1" >> "$LOG_FILE"; }

read -r INPUT_JSON
FILENAME=$(printf '%s' "$INPUT_JSON" | jq -r '.parameters.alert.syscheck.path // empty')
COMMAND=$(printf '%s' "$INPUT_JSON" | jq -r '.command // empty')
[ "$COMMAND" = "add" ] || exit 0

case "$FILENAME" in
    "$WATCH_DIR"*) ;;
    *) exit 0 ;;
esac
# the file may already be gone (tests delete it), or be something odd
[ -f "$FILENAME" ] && [ ! -L "$FILENAME" ] || exit 0
case "$FILENAME" in
    *[[:space:]]*) log "ERROR - Skipped a file name with spaces"; exit 0 ;;
esac

# wait until the file stops growing (as in the Wazuh PoC), at most 10 s
size=-1
actual_size=$(stat -c %s "$FILENAME" 2>/dev/null || echo 0)
tries=0
while [ "$size" != "$actual_size" ] && [ $tries -lt 10 ]; do
    sleep 1
    size=$actual_size
    actual_size=$(stat -c %s "$FILENAME" 2>/dev/null || echo 0)
    tries=$((tries + 1))
done
[ -f "$FILENAME" ] || exit 0

SHA256=$(sha256sum "$FILENAME" | cut -d' ' -f1)

shopt -s nullglob
for rule_file in "$RULES_DIR"/*.yar; do
    if grep -Eq '(^|[[:space:];}])include[[:space:]]*"' "$rule_file"; then
        log "ERROR - Skipped $(basename "$rule_file"): include directives are not allowed"
        continue
    fi
    if ! output=$("$YARA" -w "$rule_file" "$FILENAME" 2>&1); then
        log "ERROR - YARA failed on $(basename "$rule_file"): ${output:0:200}"
        continue
    fi
    [ -n "$output" ] || continue
    while read -r line; do
        rule_name=${line%% *}
        [ -n "$rule_name" ] && log "INFO - Scan result: $rule_name $FILENAME sha256=$SHA256"
    done <<< "$output"
done
exit 0
