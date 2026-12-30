# Lumen IDS alerts in Wazuh

Lumen IDS writes one JSON alert per line to its `--out` file (`alerts.jsonl`). Wazuh can read that
file as it grows and turn each Lumen alert into a Wazuh alert with a level and its MITRE ATT&CK
technique, so Lumen works as an extra detection engine next to the rest of your Wazuh setup.
No API key is involved: the Wazuh agent reads the file on the sensor and sends events to the
manager over its own enrolled, encrypted connection.

| File | What it is |
|---|---|
| `lumen_rules.xml` | Wazuh rules for Lumen alerts (ids 100500-100599) |
| `localfile.conf` | the `<localfile>` block that makes Wazuh read `alerts.jsonl` as JSON |
| `sample_alerts.jsonl` | 14 real alerts from the demo (12 port scan, 1 DoS, 1 brute force) |
| `test_rules.sh` | checks the rules in a throwaway Wazuh manager container |

## What the rules do

| Lumen label | Wazuh rule | Level | ATT&CK |
|---|---|---|---|
| portscan | 100510 | 8 | T1046 Network Service Discovery |
| bruteforce | 100511 | 10 | T1110 Brute Force |
| dos | 100512 | 10 | T1499 Endpoint Denial of Service |
| web | 100513 | 10 | T1190 Exploit Public-Facing Application |
| any other label | 100519 | 6 | - |
| 10 or more alerts from one source within 2 minutes | 100520 | 12 | - |

Descriptions read like `Lumen IDS: port scan from 10.10.10.10 (confidence 0.997000)`. Every field
of the Lumen alert (the six features, the plain-English explanation, the ATT&CK link) is kept in
the Wazuh event, for example `data.explanation.summary`.

## Set it up

1. **On the Wazuh manager:** copy `lumen_rules.xml` to `/var/ossec/etc/rules/`, make it owned by
   `wazuh:wazuh`, and restart the manager.
2. **On the machine running `lumen-detect`** (with a Wazuh agent enrolled to that manager): add the
   block from `localfile.conf` to `/var/ossec/etc/ossec.conf`, with the path of your `--out` file,
   and restart the agent.

Lumen alerts then reach the Wazuh manager like any other agent event and are indexed with the rest
of your alerts. (A full run with the Wazuh dashboard is the next step of issue #25.)

## Check the rules first

`test_rules.sh` feeds `sample_alerts.jsonl` through a real Wazuh manager (log collector and
analysis engine, no indexer or dashboard needed) and prints the alerts the rules produce:

```
docker run -d --name lumen-wazuh-test wazuh/wazuh-manager:4.14.8
docker cp integrations/wazuh/. lumen-wazuh-test:/tmp/lumen/
docker exec lumen-wazuh-test sh /tmp/lumen/test_rules.sh
docker rm -f lumen-wazuh-test
```

Wait about a minute after `docker run` for the manager to start. Result with Wazuh 4.14.8
(30 Dec 2026): 14 Wazuh alerts from 14 Lumen alerts, each with the rule, level and ATT&CK id in the
table above. The 10th port scan from the same source is reported as rule 100520 instead of 100510,
because Wazuh gives each event a single alert. Alerts can be written slightly out of order.

The `wazuh-logtest` tool is interactive, so the script uses the real pipeline instead.
