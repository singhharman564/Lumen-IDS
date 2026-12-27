"""MITRE ATT&CK technique for each alert label, so alerts speak an analyst's language.

The mapping is per attack family, not per alert: Lumen IDS sees connection behaviour, so it names the
technique that behaviour belongs to (for example many ports with one packet each = service discovery).
"""
from __future__ import annotations

TECHNIQUES = {
    "portscan": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
    "bruteforce": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    "dos": {"id": "T1499", "name": "Endpoint Denial of Service", "tactic": "Impact"},
    "web": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
}


def technique(label):
    """Return the ATT&CK technique for an alert label (with a link), or None for benign or unknown labels."""
    t = TECHNIQUES.get(str(label))
    if t is None:
        return None
    return {**t, "url": f"https://attack.mitre.org/techniques/{t['id']}/"}
