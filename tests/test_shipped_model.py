"""The model shipped in the repository still loads and gives the documented demo result.

This catches the most likely release problem: a library update (above all scikit-learn) that changes
how the saved model loads or predicts. The expected counts are the Docker demo's (docs/results.md).
"""
import json
from collections import Counter
from pathlib import Path

import pytest

from lumenids.detect import Detector

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "models" / "rf_window_v1.joblib"
DEMO = ROOT / "demo" / "sample_conn.log"


@pytest.mark.skipif(not (MODEL.exists() and DEMO.exists()), reason="model or demo log not present")
def test_demo_log_gives_documented_alerts():
    det = Detector(MODEL)
    bundles = []
    with DEMO.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("{"):
                b = det.add(json.loads(line))
                if b:
                    bundles.append(b)
    alerts = det.score(bundles)
    assert det.stats["flows"] == 3850
    assert det.stats["bundles"] == 191
    assert Counter(a["label"] for a in alerts) == {"portscan": 97, "dos": 49, "bruteforce": 29}
    ids = {"portscan": "T1046", "dos": "T1499", "bruteforce": "T1110"}
    assert all(a["attack"]["id"] == ids[a["label"]] for a in alerts)
