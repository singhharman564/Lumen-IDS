"""Replay a finished Zeek conn.log into another file, as if Zeek were writing it now.

Used by the Docker demo, so the detector and dashboard can run without Zeek or a lab:

    lumen-replay demo/sample_conn.log /shared/conn.log
    lumen-detect --model models/rf_window_v1.joblib --log /shared/conn.log --follow --from-start

Each record is written after the same gap it had in the original log (sped up by
--speed, and never longer than --max-gap seconds), with "ts" changed to the current
time. Only the timestamp is changed; every other field is exactly what Zeek wrote.
"""
from __future__ import annotations

import argparse
import json
import sys
import time


def replay(src, dst, speed=1.0, max_gap=0.5, start_delay=0.0, sleep=time.sleep, clock=time.time):
    """Copy JSON records from src to dst with real-time pacing. Returns the number written."""
    written = 0
    prev_ts = None
    with open(src, "r", encoding="utf-8") as fin, open(dst, "a", encoding="utf-8", newline="\n") as fout:
        if start_delay > 0:
            sleep(start_delay)
        for line in fin:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rec = json.loads(line)
                ts = float(rec["ts"])
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                continue
            if prev_ts is not None:
                gap = ts - prev_ts
                if gap < 0:                       # next capture starts: short pause between them
                    gap = max_gap * speed
                wait = min(gap / speed, max_gap)
                if wait > 0:
                    fout.flush()
                    sleep(wait)
            prev_ts = ts
            rec["ts"] = clock()
            fout.write(json.dumps(rec, separators=(",", ":")) + "\n")
            written += 1
        fout.flush()
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(description="Lumen IDS: replay a Zeek conn.log in real time")
    ap.add_argument("src", help="finished Zeek conn.log (JSON format)")
    ap.add_argument("dst", help="file to write to (appended); point lumen-detect --follow at it")
    ap.add_argument("--speed", type=float, default=1.0, help="2 = twice as fast (default 1)")
    ap.add_argument("--max-gap", type=float, default=0.5,
                    help="longest pause between two records, in seconds (default 0.5)")
    ap.add_argument("--start-delay", type=float, default=0.0,
                    help="seconds to wait before the first record (default 0)")
    args = ap.parse_args(argv)
    if args.speed <= 0:
        ap.error("--speed must be above 0")
    t0 = time.perf_counter()
    try:
        n = replay(args.src, args.dst, args.speed, args.max_gap, args.start_delay)
    except KeyboardInterrupt:
        return 0
    print(f"replay finished: {n} records in {time.perf_counter() - t0:.1f} s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
