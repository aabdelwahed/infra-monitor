#!/bin/bash
set -euo pipefail

HOSTNAME=${HOST_NAME:-$(hostname)}
API_URL="http://api:8000/api"
: "${API_KEY:?API_KEY is required}"

# v5: host procfs plus existing native v4 read-only snapshot
[[ $(cat /proc/1/comm) == systemd ]] || { echo 'Host procfs unavailable' >&2; exit 1; }
SNAP=$(cat /host-observations/snapshot.json)
jq -e '(.collected_epoch | type == "number") and (now - .collected_epoch < 180) and (now - .collected_epoch >= -60)' <<< "$SNAP" >/dev/null
export SNAP
/scripts/server_health.sh
/scripts/ssh.sh
/scripts/sudo.sh

if [ -f /var/www/html/portal/ssh.html ]; then
    SSH_REPORT=$(base64 -w 0 /var/www/html/portal/ssh.html)
    curl -fsS -X POST "$API_URL/reports" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "{\"hostname\":\"$HOSTNAME\", \"script_name\":\"ssh\", \"content\":\"$SSH_REPORT\"}"
fi
if [ -f /var/www/html/portal/sudo.html ]; then
    SUDO_REPORT=$(base64 -w 0 /var/www/html/portal/sudo.html)
    curl -fsS -X POST "$API_URL/reports" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "{\"hostname\":\"$HOSTNAME\", \"script_name\":\"sudo\", \"content\":\"$SUDO_REPORT\"}"
fi

DISK_TOTAL=$(jq -er '.disk.total' <<< "$SNAP")
DISK_USED=$(jq -er '.disk.used' <<< "$SNAP")
DISK_FREE=$(jq -er '.disk.free' <<< "$SNAP")
IO_READ=$(jq -er '.disk.read_kib' <<< "$SNAP")
IO_WRITE=$(jq -er '.disk.write_kib' <<< "$SNAP")
curl -fsS -X POST "$API_URL/disk" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "{\"hostname\":\"$HOSTNAME\", \"disk_total\":\"$DISK_TOTAL\", \"disk_used\":\"$DISK_USED\", \"disk_free\":\"$DISK_FREE\", \"disk_io_read\":\"${IO_READ}K\", \"disk_io_write\":\"${IO_WRITE}K\"}"

# ps reads the explicitly mounted host /proc; no shared PID namespace required.
PS_JSON=$(ps -eo pid,uid,pcpu,pmem,comm --no-headers --sort=-pcpu | sed -n '1,5p' | jq -R -s --arg host "$HOSTNAME" 'split("\n") | map(select(length > 0)) | map(split(" ") | map(select(length > 0)) | {hostname:$host,pid:(.[0]|tonumber),user_name:("UID:"+.[1]),cpu_percent:.[2],mem_percent:.[3],command:(.[4:]|join(" ")|gsub("[^a-zA-Z0-9_.:/ -]";"?"))})')
if [ -z "$PS_JSON" ] || [ "$PS_JSON" == "null" ]; then PS_JSON="[]"; fi
curl -fsS -X POST "$API_URL/processes" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "$PS_JSON"

HOST_USERS=$(who /var/run/utmp 2>/dev/null || true)
if [ -z "$HOST_USERS" ]; then
    USERS_JSON="[]"
else
    USERS_JSON=$(echo "$HOST_USERS" | jq -R -s --arg host "$HOSTNAME" 'split("\n") | map(select(length > 0)) | map(split(" ") | {hostname: $host, username: .[0], tty: .[1], source: (.[4] // "Local" | gsub("[()]"; ""))})')
fi
curl -fsS -X POST "$API_URL/users" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "$USERS_JSON"

SERVICES_JSON=$(jq -ec --arg host "$HOSTNAME" '.services | map({hostname:$host,service_name:(.name|sub("\\.service$";"")),status:.state})' <<< "$SNAP")
curl -fsS -X POST "$API_URL/services" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "$SERVICES_JSON"

if [ -s /var/www/html/portal/trivy-host.json ]; then
    CVE_JSON=$(jq --arg host "$HOSTNAME" '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL" or .Severity == "HIGH") | {hostname: $host, cve_id: .VulnerabilityID, severity: .Severity, description: (.Title // "No description")}]' /var/www/html/portal/trivy-host.json)
    curl -fsS -X POST "$API_URL/cves" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "$CVE_JSON"
    CRITICAL_CVES=$(echo "$CVE_JSON" | jq '[.[] | select(.severity=="CRITICAL")] | length')
    HIGH_CVES=$(echo "$CVE_JSON" | jq '[.[] | select(.severity=="HIGH")] | length')
else
    CRITICAL_CVES=0; HIGH_CVES=0
fi

CPU_LOAD=$(awk '{print $1}' /proc/loadavg)
MEM_USAGE=$(awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {if(t>0 && a>=0 && a<=t) printf "%.2f%%",100*(t-a)/t; else exit 1}' /proc/meminfo)
curl -fsS -X POST "$API_URL/metrics" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -d "{\"hostname\":\"$HOSTNAME\", \"cpu_load\":\"$CPU_LOAD\", \"memory_usage\":\"$MEM_USAGE\", \"critical_cves\":${CRITICAL_CVES:-0}, \"high_cves\":${HIGH_CVES:-0}}"

echo "All data sent."
