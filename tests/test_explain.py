import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from lumenids.features import FEATURES

shap = pytest.importorskip("shap")
from lumenids.explain import Explainer  # noqa: E402


def _toy_model():
    rng = np.random.default_rng(0)
    rows, labels = [], []
    for _ in range(300):                                   # normal traffic: one service, many packets
        rows.append([1, 1, 1.0, 0.0, rng.integers(5, 9), rng.integers(5, 9)]); labels.append("benign")
    for _ in range(300):                                   # scan: 20 different ports, one packet each
        rows.append([20, 1, 0.05, rng.random() * 0.1, 1, 1]); labels.append("portscan")
    frame = pd.DataFrame(rows, columns=FEATURES)
    return RandomForestClassifier(n_estimators=30, random_state=0).fit(frame, labels)


def _scan_alert():
    raw = {"n_dst_ports": 20, "n_dst_hosts": 1, "top_port_share": 0.05,
           "no_reply_share": 0.0, "mean_fwd_pkts": 1.0, "mean_bwd_pkts": 1.0}
    return {"label": "portscan"}, raw


def test_scan_explanation_names_the_right_features():
    ex = Explainer(_toy_model(), FEATURES, baseline={"n_dst_ports": 1.0})
    alert, raw = _scan_alert()
    ex.explain([(alert, raw)])
    top = alert["explanation"]["top_features"]
    assert 1 <= len(top) <= 3
    assert top[0]["feature"] in {"n_dst_ports", "top_port_share", "mean_fwd_pkts", "mean_bwd_pkts"}
    assert all(t["shap"] > 0 for t in top)
    assert "portscan" in alert["explanation"]["summary"]


def test_identical_bundles_reuse_the_explanation():
    ex = Explainer(_toy_model(), FEATURES)
    items = [_scan_alert() for _ in range(10)]
    ex.explain(items)
    assert ex.computed == 1 and ex.reused == 9


def test_time_budget_skips_instead_of_blocking():
    ex = Explainer(_toy_model(), FEATURES, budget_s=0.0)
    alerts = []
    for i in range(3):
        a, raw = _scan_alert()
        raw = dict(raw, n_dst_ports=20 + i)              # different rows, so no cache hits
        alerts.append((a, raw))
    ex.explain(alerts)
    skipped = [a for a, _ in alerts if "skipped" in a["explanation"]]
    assert len(skipped) >= 1
