"""The Wazuh rules in integrations/wazuh stay in step with Lumen's labels and ATT&CK mapping."""
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from lumenids.attack import TECHNIQUES

WAZUH = Path(__file__).resolve().parents[1] / "integrations" / "wazuh"


def _rules():
    root = ET.parse(WAZUH / "lumen_rules.xml").getroot()
    return root.findall("rule")


def test_rule_ids_are_unique_and_in_the_reserved_range():
    ids = [int(r.get("id")) for r in _rules()]
    assert len(ids) == len(set(ids))
    assert all(100500 <= i <= 100599 for i in ids)


def test_every_attack_family_has_a_rule_with_its_attack_technique():
    found = {}
    for r in _rules():
        label = r.find("field[@name='label']")
        if label is not None and r.find("if_sid") is not None:
            found[label.text.strip("^$")] = [m.text for m in r.findall("mitre/id")]
    for label, t in TECHNIQUES.items():
        assert found.get(label) == [t["id"]], label


def test_sample_alerts_have_the_fields_the_rules_match_on():
    lines = (WAZUH / "sample_alerts.jsonl").read_text().splitlines()
    assert len(lines) >= 10                      # enough to trigger the repeated-source rule
    for line in lines:
        a = json.loads(line)
        assert isinstance(a["bundle_flows"], int) and a["label"] and a["src_ip"]
        assert a["attack"]["id"] == TECHNIQUES[a["label"]]["id"]
