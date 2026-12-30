#!/bin/sh
# Check lumen_rules.xml inside a throwaway Wazuh manager container, through the real pipeline:
# the log collector reads Lumen alerts as JSON, the analysis engine applies the rules, and the
# Wazuh alerts they produce are printed (rule id, level, ATT&CK id, description).
#
# On the host (PowerShell or bash), from the repository folder:
#   docker run -d --name lumen-wazuh-test wazuh/wazuh-manager:4.14.8
#   docker cp integrations/wazuh/. lumen-wazuh-test:/tmp/lumen/
#   docker exec lumen-wazuh-test sh /tmp/lumen/test_rules.sh
#   docker rm -f lumen-wazuh-test          (when finished)
set -eu
OSSEC=/var/ossec
SRC=/tmp/lumen
IN=/tmp/lumen_alerts.jsonl
ALERTS=$OSSEC/logs/alerts/alerts.json

: > "$IN"
if ! grep -q "$IN" "$OSSEC/etc/ossec.conf"; then
  cat >> "$OSSEC/etc/ossec.conf" <<EOF
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>$IN</location>
  </localfile>
</ossec_config>
EOF
fi
cp "$SRC/lumen_rules.xml" "$OSSEC/etc/rules/lumen_rules.xml"
chown wazuh:wazuh "$OSSEC/etc/rules/lumen_rules.xml"

echo "restarting Wazuh with the Lumen rules..."
"$OSSEC/bin/wazuh-control" restart > /dev/null 2>&1 || {
  echo "Wazuh did not restart. Last lines of ossec.log:"; tail -n 15 "$OSSEC/logs/ossec.log"; exit 1; }
sleep 15                                     # let the log collector start watching the file
if grep -i "lumen_rules" "$OSSEC/logs/ossec.log" | grep -iq "error\|critical"; then
  echo "Wazuh reported a problem with lumen_rules.xml:"
  grep -i "lumen_rules" "$OSSEC/logs/ossec.log" | tail -n 5
  exit 1
fi

before=0
[ -f "$ALERTS" ] && before=$(wc -l < "$ALERTS")
cat "$SRC/sample_alerts.jsonl" >> "$IN"
echo "fed $(wc -l < "$SRC/sample_alerts.jsonl") Lumen alerts; waiting for Wazuh..."
sleep 10

tail -n +"$((before + 1))" "$ALERTS" | "$OSSEC/framework/python/bin/python3" -c '
import json, sys
n = 0
for line in sys.stdin:
    a = json.loads(line)
    r = a["rule"]
    if not r["id"].startswith("1005"):
        continue
    n += 1
    mitre = ",".join(r.get("mitre", {}).get("id", [])) or "-"
    print("%s  level %2s  %-6s %s" % (r["id"], r["level"], mitre, r["description"]))
print(f"{n} Wazuh alerts from the Lumen rules")
'
