#!/bin/bash
WEB_DIR="/var/www/html/portal"
OUTPUT_FILE="${WEB_DIR}/ssh.html"
TMP_FILE="/tmp/ssh_events.tmp"
RAW_LOG="/tmp/ssh_raw.log"
tail -n 1000 /var/log/secure | grep "sshd" > "$RAW_LOG"
> "$TMP_FILE"
while read -r line; do
    TIME=$(echo "$line" | awk '{print $1" "$2" "$3}')
    if echo "$line" | grep -q "Failed password"; then
        if echo "$line" | grep -q "invalid user"; then USER=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="user") print $(i+1)}'); else USER=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="for") print $(i+1)}'); fi
        IP=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}')
        EVENT="FAILED_LOGIN"
    elif echo "$line" | grep -q "Accepted password"; then
        USER=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="for") print $(i+1)}')
        IP=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}')
        EVENT="SUCCESS_LOGIN"
    else continue; fi
    [[ -z "$IP" ]] && IP="LocalHost"
    [[ -z "$USER" ]] && USER="unknown"
    echo "$TIME|$USER|$IP|$EVENT" >> "$TMP_FILE"
done < "$RAW_LOG"
cat <<HTML > "$OUTPUT_FILE"
<!DOCTYPE html><html><body style="background:#111;color:#e2e8f0;font-family:monospace;padding:20px;"><h1>SSH Audit</h1><table border="1" style="width:100%;border-collapse:collapse;"><tr><th>Time</th><th>User</th><th>IP</th><th>Event</th></tr>
HTML
while IFS="|" read TIME USER IP EVENT; do echo "<tr><td>$TIME</td><td>$USER</td><td>$IP</td><td>$EVENT</td></tr>" >> "$OUTPUT_FILE"; done < "$TMP_FILE"
echo "</table></body></html>" >> "$OUTPUT_FILE"
rm -f "$TMP_FILE" "$RAW_LOG"
chmod 644 "$OUTPUT_FILE"
