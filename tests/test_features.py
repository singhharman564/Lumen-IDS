import numpy as np
import pandas as pd

from lumenids.features import FEATURES, K, bundle_features


def reference_pandas(df):
    """The pandas version used in notebook 07, for one bundle."""
    return {
        "n_dst_ports": df["dst_port"].nunique(),
        "n_dst_hosts": df["dst_ip"].nunique(),
        "top_port_share": df["dst_port"].value_counts().max() / len(df),
        "no_reply_share": (df["bwd"] == 0).mean(),
        "mean_fwd_pkts": df["fwd"].mean(),
        "mean_bwd_pkts": df["bwd"].mean(),
    }


def test_matches_notebook_version():
    rng = np.random.default_rng(0)
    for _ in range(25):
        df = pd.DataFrame({
            "dst_ip": rng.choice(["a", "b", "c"], K),
            "dst_port": rng.choice([21, 22, 80, 443, 8080, 33000], K),
            "fwd": rng.integers(0, 12, K),
            "bwd": rng.integers(0, 12, K),
        })
        flows = list(zip(df["dst_ip"], df["dst_port"], df["fwd"], df["bwd"]))
        got = bundle_features(flows)
        want = reference_pandas(df)
        assert set(got) == set(FEATURES)
        for name in FEATURES:
            assert abs(got[name] - float(want[name])) < 1e-9, name


def test_scan_looks_different_from_one_service():
    scan = [("t", p, 1, 1) for p in range(1000, 1000 + K)]
    web = [("t", 80, 6, 5) for _ in range(K)]
    s, w = bundle_features(scan), bundle_features(web)
    assert s["n_dst_ports"] == K and w["n_dst_ports"] == 1
    assert w["top_port_share"] == 1.0 and s["top_port_share"] == 1 / K
