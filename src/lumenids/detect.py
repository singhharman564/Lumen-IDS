"""Score a Zeek conn.log (JSON format) and print one alert per suspicious bundle.

Replay a finished log:
    lumen-detect --model models/rf_window_v1.joblib --log data/captures/zeek_portscan_01/conn.log

Follow a log that Zeek is still writing:
    lumen-detect --model models/rf_window_v1.joblib --log conn.log --follow

Every source IP gets its own buffer. When a buffer holds K flows, the bundle is
scored and the buffer starts again. Alerts are printed as JSON lines.

In follow mode the detector waits for the log to appear, and keeps going when Zeek's
log rotation (zeekctl, every hour by default) replaces conn.log with a new file.
"""
from __future__ import annotations

import argparse
import json
import os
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


def _file_changed(path, handle):
    """'replaced' if path now names another file, 'truncated' if it got shorter, else None."""
    try:
        st = os.stat(path)
    except FileNotFoundError:          # moved away and the new file is not there yet
        return None
    cur = os.fstat(handle.fileno())
    if (st.st_ino, st.st_dev) != (cur.st_ino, cur.st_dev):
        return "replaced"
    if st.st_size < handle.tell():
        return "truncated"
    return None


def _records(path, follow, from_start=False, poll=0.05, check_every=1.0,
             sleep=time.sleep, clock=time.monotonic, info=None):
    """Yield parsed JSON records from a Zeek log.

    With follow=True, keep waiting for new lines and yield None whenever caught up, so the
    caller can score what it has. Follow mode starts at the end of the file unless from_start
    is set, waits for the file if it does not exist yet, and survives log rotation: every
    check_every seconds it checks whether the path now names a different file (zeekctl moved
    the old one away) or the file got shorter. The rest of the old file is read first, then
    the new file from its first line. Per-source bundles live in the Detector, so flows that
    are part way to a bundle are kept across the switch.
    """
    info = info if info is not None else {}
    info.setdefault("rotations", 0)
    if not follow:
        handle = open(path, "rb")
    else:
        handle, waited = None, False
        while handle is None:
            try:
                handle = open(path, "rb")
            except FileNotFoundError:
                if not waited:
                    print(f"waiting for {path} to appear", file=sys.stderr)
                    waited = True
                yield None
                sleep(poll)
        if not from_start and not waited:   # a file that appears later is all new
            handle.seek(0, 2)
    partial, bad, pending = b"", 0, None
    last_check = clock()
    try:
        while True:
            chunk = handle.readline()
            if chunk:
                if not chunk.endswith(b"\n"):        # Zeek is still writing this line
                    partial += chunk
                    continue
                line, partial = (partial + chunk).decode("utf-8", errors="replace").strip(), b""
                if not line or line.startswith("#"):
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    bad += 1
                    if bad == 5:
                        print("warning: several lines are not JSON. Run Zeek with "
                              "LogAscii::use_json=T", file=sys.stderr)
                continue
            if not follow:
                return
            if pending is not None:               # old file fully read: switch to the new one
                handle.close()
                handle, pending, partial = pending, None, b""
                info["rotations"] += 1
                print(f"{path} was rotated; now reading the new file", file=sys.stderr)
                continue
            if clock() - last_check >= check_every:
                last_check = clock()
                change = _file_changed(path, handle)
                if change == "truncated":
                    handle.seek(0)
                    partial = b""
                    continue
                if change == "replaced":
                    try:
                        pending = open(path, "rb")
                    except FileNotFoundError:
                        pending = None
                    continue                      # read anything left in the old file first
            yield None                            # caught up: lets the caller score what it has
            sleep(poll)
    finally:
        handle.close()
        if pending is not None:
            pending.close()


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
    if not args.follow and not os.path.exists(args.log):
        print(f"error: {args.log} does not exist", file=sys.stderr)
        return 2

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
    info = {}
    try:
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

            for rec in _records(args.log, follow=True, from_start=args.from_start, info=info):
                if rec is None:
                    flush()
                    continue
                done = det.add(rec)
                if done:
                    pending.append((done, time.perf_counter()))
                    if len(pending) >= 50:
                        flush()
        else:
            done = [b for b in (det.add(r) for r in _records(args.log, follow=False)) if b]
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
    if info.get("rotations"):
        print(f"log rotations followed: {info['rotations']}", file=sys.stderr)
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
