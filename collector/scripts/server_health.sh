#!/bin/bash
set -euo pipefail
: "${SNAP:?Host snapshot missing}"
MEM=$(awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {if(t>0) printf "%.1f",100*(t-a)/t; else exit 1}' /proc/meminfo)
LOAD=$(awk '{print $1}' /proc/loadavg)
UP=$(awk '{printf "%.1f hours",$1/3600}' /proc/uptime)
DISK=$(jq -r '.disk.used + " / " + .disk.total' <<< "$SNAP")
cat > /var/www/html/portal/health.html <<EOF
<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="background:#0a0a0a;color:#e2e8f0;padding:20px"><h1>Host System Health</h1><p>CPU load (1 min): $LOAD</p><p>Memory: $MEM%</p><p>Root filesystem: $DISK</p><p>Uptime: $UP</p></body></html>
EOF
