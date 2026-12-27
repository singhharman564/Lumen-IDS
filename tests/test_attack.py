from lumenids.attack import TECHNIQUES, technique


def test_every_attack_family_has_a_technique_with_a_mitre_link():
    for label in ["portscan", "bruteforce", "dos", "web"]:
        t = technique(label)
        assert t["id"].startswith("T") and t["name"] and t["tactic"]
        assert t["url"] == f"https://attack.mitre.org/techniques/{t['id']}/"


def test_benign_and_unknown_labels_have_none():
    assert technique("benign") is None
    assert technique("something-new") is None


def test_mapping_is_not_changed_by_callers():
    t = technique("portscan")
    t["id"] = "changed"
    assert TECHNIQUES["portscan"]["id"] == "T1046"
