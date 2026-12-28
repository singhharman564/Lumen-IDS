"""Rebuild the online demo (GitHub Pages, served from docs/) from demo/sample_conn.log.

    python scripts/build_demo_site.py

Replays the sample capture as the Docker demo does (10x speed), but with a fixed clock so the
result is the same every time, scores it with explanations, and writes docs/index.html and
docs/alerts.json: a read-only snapshot of the dashboard that needs no server.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from lumenids import dashboard, detect
from lumenids.replay import replay

ROOT = Path(__file__).resolve().parents[1]
START = 1798405200.0      # 28 December 2026, 10:00 New Zealand time: the v1.0.0 release day
NOTE = ("Read-only demo: 175 alerts from real traffic recorded in an isolated lab (a port scan, "
        "a SYN flood and an FTP brute-force run), replayed as in the Docker demo. "
        "Run it yourself with: docker compose up --build")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        replayed = Path(tmp) / "conn.log"
        alerts = Path(tmp) / "alerts.jsonl"
        clock = {"t": START}

        def sleep(seconds):
            clock["t"] += seconds

        replay(ROOT / "demo" / "sample_conn.log", replayed, speed=10, max_gap=0.1,
               sleep=sleep, clock=lambda: clock["t"])
        detect.main(["--model", str(ROOT / "models" / "rf_window_v1.joblib"), "--log", str(replayed),
                     "--explain", "--out", str(alerts)])
        n = dashboard.export_site(alerts, ROOT / "docs", NOTE)
    (ROOT / "docs" / ".nojekyll").write_text("", encoding="utf-8")
    print(f"docs/index.html and docs/alerts.json written ({n} alerts)", file=sys.stderr)


if __name__ == "__main__":
    main()
