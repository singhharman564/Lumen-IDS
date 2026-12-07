"""Feature code shared by training (notebook 07) and live detection.

A bundle is K consecutive flows from one source IP. Each flow is a tuple
(dst_ip, dst_port, fwd_pkts, bwd_pkts). Training and detection must use this
same function, otherwise the model sees different numbers in the tool than it
saw during training.
"""
from __future__ import annotations

K = 20  # flows per bundle

FEATURES = [
    "n_dst_ports", "n_dst_hosts", "top_port_share",
    "no_reply_share", "mean_fwd_pkts", "mean_bwd_pkts",
]


def bundle_features(flows):
    """Return the six bundle features for a list of flows."""
    n = len(flows)
    if n == 0:
        raise ValueError("a bundle needs at least one flow")
    port_counts = {}
    for _dst, port, _fwd, _bwd in flows:
        port_counts[port] = port_counts.get(port, 0) + 1
    return {
        "n_dst_ports": len(port_counts),
        "n_dst_hosts": len({f[0] for f in flows}),
        "top_port_share": max(port_counts.values()) / n,
        "no_reply_share": sum(1 for f in flows if f[3] == 0) / n,
        "mean_fwd_pkts": sum(f[2] for f in flows) / n,
        "mean_bwd_pkts": sum(f[3] for f in flows) / n,
    }
