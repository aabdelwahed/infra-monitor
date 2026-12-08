#!/bin/bash
WEB_DIR="/var/www/html/portal"
OUTPUT_FILE="${WEB_DIR}/sudo.html"
cat <<HTML > "$OUTPUT_FILE"
<!DOCTYPE html><html><body style="background:#111;color:#e2e8f0;font-family:monospace;padding:20px;"><h1>Sudo Audit</h1><table border="1" style="width:100%;border-collapse:collapse;"><tr><th>Raw Log Entry</th></tr>
HTML
grep "sudo" /var/log/secure | tail -n 20 | while read -r line; do
    SAFE_LINE=$(echo "$line" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
    echo "<tr><td>$SAFE_LINE</td></tr>" >> "$OUTPUT_FILE"
done
echo "</table></body></html>" >> "$OUTPUT_FILE"
chmod 644 "$OUTPUT_FILE"
