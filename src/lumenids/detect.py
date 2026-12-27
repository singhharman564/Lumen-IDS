"""Score a Zeek conn.log (JSON format) and print one alert per suspicious bundle.

Replay a finished log:
    lumen-detect --model models/rf_window_v1.joblib --log data/captures/zeek_portscan_01/conn.log

Follow a log that Zeek is still writing:
    lumen-detect --model models/rf_window_v1.joblib --log conn.log --follow

Every source IP gets its own buffer. When a buffer holds K flows, the bundle is
scored and the buffer starts again. Alerts are printed as JSON lines.
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from collections import defaultdict

import joblib
import pandas as pd

from .features import K, bundle_features
from .attack import technique


def _num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def parse_flow(rec):
    """Return (ts, src_ip, flow) for one conn.log record, or None if unusable.

    flow is (dst_ip, dst_port, fwd_pkts, bwd_pkts). Missing packet counts are 0,
    the same rule that was used for training.
    """
    try:
        ts = float(rec["ts"])
        src = rec["id.orig_h"]
        dst = rec["id.resp_h"]
        port = int(rec["id.resp_p"])
    except (KeyError, TypeError, ValueError):
        return None
    return ts, src, (dst, port, _num(rec.get("orig_pkts")), _num(rec.get("resp_pkts")))


class Detector:
    def __init__(self, model_path, k=K):
        saved = joblib.load(model_path)
        self.model = saved["model"]
        self.features = saved["features"]
        self.baseline = saved.get("baseline")      # median benign values, used in explanations
        self.explainer = None
        self.k = k
        self.buffers = defaultdict(list)
        self.stats = {"flows": 0, "skipped": 0, "bundles": 0, "alerts": 0}

    def add(self, rec):
        """Add one record. Returns a finished bundle dict, or None."""
        parsed = parse_flow(rec)
        if parsed is None:
            self.stats["skipped"] += 1
            return None
        ts, src, flow = parsed
        self.stats["flows"] += 1
        buf = self.buffers[src]
        buf.append(flow)
        if len(buf) < self.k:
            return None
        feats = bundle_features(buf)
        self.buffers[src] = []
        self.stats["bundles"] += 1
        return {"ts": ts, "src_ip": src, "features": feats}

    def enable_explanations(self, **kwargs):
        from .explain import Explainer          # needs the shap package
        self.explainer = Explainer(self.model, self.features, self.baseline, **kwargs)

    def score(self, bundles, include_benign=False):
        """Score finished bundles. Returns a list of alert dicts."""
        if not bundles:
            return []
        frame = pd.DataFrame([[b["features"][c] for c in self.features] for b in bundles],
                             columns=self.features)
        proba = self.model.predict_proba(frame)
        classes = list(self.model.classes_)
        alerts, raw = [], []
        for b, p in zip(bundles, proba):
            best = max(range(len(classes)), key=lambda i: p[i])
            label = str(classes[best])
            if label == "benign" and not include_benign:
                continue
            alerts.append({
                "time": b["ts"],
                "src_ip": b["src_ip"],
                "label": label,
                "confidence": round(float(p[best]), 3),
                "bundle_flows": self.k,
                "features": {k: round(v, 3) for k, v in b["features"].items()},
            })
            if technique(label):
                alerts[-1]["attack"] = technique(label)
            raw.append(b["features"])
        if self.explainer:
            self.explainer.explain([(a, r) for a, r in zip(alerts, raw) if a["label"] != "benign"])
        self.stats["alerts"] += sum(1 for a in alerts if a["label"] != "benign")
        return alerts


def _emit(alerts, out):
    for a in alerts:
        out.write(json.dumps(a) + "\n")
    out.flush()


def _records(handle, follow, poll=0.05):
    """Yield parsed JSON records; with follow=True keep waiting for new lines."""
    partial = ""
    bad = 0
    while True:
        chunk = handle.readline()
        if not chunk:
            if not follow:
                return
            yield None                      # caught up: lets the caller score what it has
            time.sleep(poll)
            continue
        if not chunk.endswith("\n"):          # Zeek is still writing this line
            partial += chunk
            continue
        line, partial = partial + chunk, ""
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            if bad == 5:
                print("warning: several lines are not JSON. Run Zeek with "
                      "LogAscii::use_json=T", file=sys.stderr)


def _stop_on_sigterm():
    """Treat SIGTERM (sent by `docker stop`) like Ctrl+C, so the summary still prints."""
    def handler(signum, frame):
        raise KeyboardInterrupt
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Lumen IDS: detect attacks in a Zeek conn.log")
    ap.add_argument("--model", required=True, help="saved model (.joblib)")
    ap.add_argument("--log", required=True, help="Zeek conn.log in JSON format")
    ap.add_argument("--follow", action="store_true", help="keep reading new lines (live mode)")
    ap.add_argument("--from-start", action="store_true", help="with --follow, start at the top of the file")
    ap.add_argument("--all", action="store_true", help="also print benign bundles (for debugging)")
    ap.add_argument("--explain", action="store_true",
                    help="add a SHAP explanation to every alert (needs: pip install shap)")
    ap.add_argument("--out", help="write alerts to this file instead of the screen")
    args = ap.parse_args(argv)

    _stop_on_sigterm()
    det = Detector(args.model)
    if args.explain:
        try:
            det.enable_explanations()
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    out = open(args.out, "w") if args.out else sys.stdout
    t0 = time.perf_counter()
    timings = []
    try:
        with open(args.log, "r", encoding="utf-8") as fh:
            if args.follow and not args.from_start:
                fh.seek(0, 2)
            if args.follow:
                det.model.n_jobs = 1        # one row at a time is faster without a thread pool
                pending = []                # (bundle, time it was completed)

                def flush():
                    if not pending:
                        return
                    alerts = det.score([b for b, _ in pending], include_benign=args.all)
                    now_perf, now_wall = time.perf_counter(), time.time()
                    by_src_ts = {(b["src_ip"], b["ts"]): t for b, t in pending}
                    for a in alerts:
                        t_done = by_src_ts[(a["src_ip"], a["time"])]
                        a["timing"] = {"scoring_ms": round((now_perf - t_done) * 1000, 2),
                                       "delay_s": round(now_wall - a["time"], 2)}
                    for b, t_done in pending:
                        timings.append(((now_perf - t_done) * 1000, now_wall - b["ts"]))
                    pending.clear()
                    _emit(alerts, out)

                for rec in _records(fh, follow=True):
                    if rec is None:
                        flush()
                        continue
                    done = det.add(rec)
                    if done:
                        pending.append((done, time.perf_counter()))
                        if len(pending) >= 50:
                            flush()
            else:
                done = [b for b in (det.add(r) for r in _records(fh, follow=False)) if b]
                _emit(det.score(done, include_benign=args.all), out)
    except KeyboardInterrupt:
        pass
    finally:
        if args.out:
            out.close()
    secs = time.perf_counter() - t0
    s = det.stats
    print(f"flows read {s['flows']}, skipped {s['skipped']}, bundles scored {s['bundles']}, "
          f"alerts {s['alerts']}, {secs:.2f} s", file=sys.stderr)
    if det.explainer:
        print(f"explanations: {det.explainer.computed} calculated, {det.explainer.reused} reused from cache",
              file=sys.stderr)
    if timings:
        sc = sorted(t[0] for t in timings)
        dl = sorted(t[1] for t in timings)
        mid = len(sc) // 2
        print(f"live timing over {len(sc)} bundles: scoring median {sc[mid]:.2f} ms, max {sc[-1]:.2f} ms; "
              f"flow-start to alert median {dl[mid]:.2f} s, max {dl[-1]:.2f} s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
