"""Explain why a bundle was flagged, using SHAP values for the predicted class.

shap is imported only when an Explainer is created, so the detector still runs
without it (pip install shap turns explanations on).

Explaining is slow for a large forest (a few hundred milliseconds per bundle), so:
  - identical bundles share one explanation (a scan produces thousands of them),
  - each call to explain() has a time budget; bundles beyond it are marked skipped.
"""
from __future__ import annotations

import time
from collections import OrderedDict

import numpy as np

MEANINGS = {
    "n_dst_ports": "distinct destination ports",
    "n_dst_hosts": "distinct destination hosts",
    "top_port_share": "share of flows to the most-used port",
    "no_reply_share": "share of flows with no reply",
    "mean_fwd_pkts": "average packets sent per flow",
    "mean_bwd_pkts": "average packets received per flow",
}


class Explainer:
    def __init__(self, model, features, baseline=None, top_k=3, cache_size=2000, budget_s=2.0):
        try:
            import shap
        except ImportError as exc:
            raise RuntimeError("explanations need the shap package: pip install shap") from exc
        self.explainer = shap.TreeExplainer(model)
        self.classes = [str(c) for c in model.classes_]
        self.features = list(features)
        self.baseline = baseline or {}
        self.top_k = top_k
        self.cache_size = cache_size
        self.budget_s = budget_s
        self.cache = OrderedDict()
        self.computed = 0          # explanations actually calculated
        self.reused = 0            # explanations taken from the cache

    def _class_values(self, raw, class_idx):
        x = np.array([[raw[f] for f in self.features]], dtype=float)
        sv = self.explainer.shap_values(x, check_additivity=False)
        if isinstance(sv, list):                      # older shap: one array per class
            return np.asarray(sv[class_idx])[0]
        return np.asarray(sv)[0, :, class_idx]        # newer shap: (rows, features, classes)

    def _top(self, raw, values):
        order = np.argsort(-values)
        top = []
        for i in order[: self.top_k]:
            if values[i] <= 0.001:                    # only features that pushed toward this label
                break
            name = self.features[i]
            item = {"feature": name, "meaning": MEANINGS.get(name, name),
                    "value": round(float(raw[name]), 3), "shap": round(float(values[i]), 3)}
            if name in self.baseline:
                item["normal_traffic"] = self.baseline[name]
            top.append(item)
        return top

    @staticmethod
    def sentence(label, top):
        if not top:
            return f"flagged as {label}; no single feature stands out"
        parts = []
        for t in top:
            s = f"{t['meaning']} = {t['value']:g}"
            if "normal_traffic" in t:
                s += f" (normal traffic: {t['normal_traffic']:g})"
            parts.append(s)
        return f"flagged as {label} mainly because " + "; ".join(parts)

    def explain(self, items):
        """items: list of (alert, raw_features). Adds an 'explanation' to each alert in place."""
        started = time.perf_counter()
        for alert, raw in items:
            idx = self.classes.index(alert["label"])
            key = (idx, tuple(round(raw[f], 3) for f in self.features))
            top = self.cache.get(key)
            if top is None:
                if time.perf_counter() - started > self.budget_s:
                    alert["explanation"] = {"skipped": "time budget used up; see neighbouring alerts"}
                    continue
                top = self._top(raw, self._class_values(raw, idx))
                self.cache[key] = top
                self.computed += 1
                if len(self.cache) > self.cache_size:
                    self.cache.popitem(last=False)
            else:
                self.cache.move_to_end(key)
                self.reused += 1
            alert["explanation"] = {"summary": self.sentence(alert["label"], top), "top_features": top}
