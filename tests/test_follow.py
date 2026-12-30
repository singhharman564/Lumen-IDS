"""Following a live Zeek log: rotation, truncation and a log that does not exist yet (issue #24)."""
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from lumenids import detect
from lumenids.detect import _records

ROOT = Path(__file__).resolve().parents[1]

# Windows will not rename a file that another program has open, and zeekctl does not run there.
needs_rename = pytest.mark.skipif(sys.platform == "win32", reason="rename rotation is a Linux/macOS case")


class FakeTime:
    """A clock that only moves when the code under test sleeps."""
    def __init__(self):
        self.now = 0.0

    def sleep(self, seconds):
        self.now += seconds

    def clock(self):
        return self.now


def _lines(path, ids, mode="a"):
    with open(path, mode, encoding="utf-8") as fh:
        for i in ids:
            fh.write(json.dumps({"uid": i}) + "\n")


def _follow(path, **kw):
    t = FakeTime()
    kw.setdefault("check_every", 0)
    return _records(str(path), follow=True, from_start=True, sleep=t.sleep, clock=t.clock, **kw)


def _take(gen, idle=3):
    """Read records until the follower has been caught up `idle` times in a row."""
    got, quiet = [], 0
    while quiet < idle:
        rec = next(gen)
        if rec is None:
            quiet += 1
        else:
            got.append(rec["uid"])
            quiet = 0
    return got


@needs_rename
def test_follows_a_rename_rotation_without_losing_or_repeating_lines(tmp_path):
    log = tmp_path / "conn.log"
    _lines(log, ["a1", "a2", "a3"])
    info = {}
    gen = _follow(log, info=info)
    assert _take(gen) == ["a1", "a2", "a3"]

    log.rename(tmp_path / "conn.2026-12-30.log")         # what zeekctl does every hour
    _lines(tmp_path / "conn.2026-12-30.log", ["a4"])     # Zeek's last write to the old file
    _lines(log, ["b1", "b2"], mode="w")                   # Zeek starts a new conn.log
    assert _take(gen) == ["a4", "b1", "b2"]
    assert info["rotations"] == 1

    _lines(log, ["b3"])
    assert _take(gen) == ["b3"]


@needs_rename
def test_keeps_reading_the_old_file_while_the_new_one_is_missing(tmp_path):
    log = tmp_path / "conn.log"
    _lines(log, ["a1"])
    gen = _follow(log)
    assert _take(gen) == ["a1"]
    log.rename(tmp_path / "old.log")
    assert _take(gen) == []                               # no crash while conn.log is gone
    _lines(log, ["b1"], mode="w")
    assert _take(gen) == ["b1"]


def test_starts_again_when_the_file_is_truncated(tmp_path):
    log = tmp_path / "conn.log"
    _lines(log, ["a1", "a2", "a3"])
    gen = _follow(log)
    assert _take(gen) == ["a1", "a2", "a3"]
    _lines(log, ["b1"], mode="w")                         # same file, emptied and rewritten
    assert _take(gen) == ["b1"]


def test_waits_for_a_log_that_does_not_exist_yet(tmp_path, capsys):
    log = tmp_path / "conn.log"
    gen = _records(str(log), follow=True, sleep=lambda s: None)   # from_start not set
    assert next(gen) is None
    assert "waiting for" in capsys.readouterr().err
    _lines(log, ["a1", "a2"], mode="w")
    assert _take(gen) == ["a1", "a2"]                     # a file that appears later is read from its start


def test_follow_without_from_start_skips_what_is_already_there(tmp_path):
    log = tmp_path / "conn.log"
    _lines(log, ["old"])
    gen = _records(str(log), follow=True, sleep=lambda s: None, check_every=0)
    assert _take(gen) == []
    _lines(log, ["new"])
    assert _take(gen) == ["new"]


def test_a_half_written_line_is_held_until_it_is_finished(tmp_path):
    log = tmp_path / "conn.log"
    log.write_text('{"uid": "a1"}\n{"uid": ')
    gen = _follow(log)
    assert _take(gen) == ["a1"]
    with open(log, "a", encoding="utf-8") as fh:
        fh.write('"a2"}\n')
    assert _take(gen) == ["a2"]


def test_check_every_limits_how_often_the_file_is_checked(tmp_path, monkeypatch):
    log = tmp_path / "conn.log"
    _lines(log, ["a1"])
    calls = []
    real = detect._file_changed
    monkeypatch.setattr(detect, "_file_changed", lambda p, h: calls.append(1) or real(p, h))
    gen = _follow(log, poll=0.05, check_every=1.0)
    for _ in range(100):                                  # 100 idle polls = 5 s of fake time
        next(gen)
    assert 4 <= len(calls) <= 6


def test_missing_log_without_follow_is_a_clear_error(tmp_path, capsys):
    out = tmp_path / "alerts.jsonl"
    out.write_text("keep me\n")
    code = detect.main(["--model", str(ROOT / "models" / "rf_window_v1.joblib"),
                        "--log", str(tmp_path / "nope.log"), "--out", str(out)])
    assert code == 2
    assert "does not exist" in capsys.readouterr().err
    assert out.read_text() == "keep me\n"                 # the alerts file is not emptied


@needs_rename
def test_live_detector_keeps_alerting_across_a_rotation(tmp_path):
    """End to end: a port scan split over two files, with a rotation in between."""
    demo = (ROOT / "demo" / "sample_conn.log").read_text().splitlines()
    scan = [json.loads(l) for l in demo if l.strip()]
    # Kali's TCP flows: the first 235 are the normal-traffic sample, the port scan follows.
    scan = [r for r in scan if r.get("id.orig_h") == "10.10.10.10" and r.get("proto") == "tcp"][400:800]
    for i, r in enumerate(scan):                          # distinct start times, one per flow
        r["ts"] = 1798400000.0 + i * 0.01
    log, out = tmp_path / "conn.log", tmp_path / "alerts.jsonl"
    log.write_text("")
    proc = subprocess.Popen(
        [sys.executable, "-m", "lumenids.detect", "--model", str(ROOT / "models" / "rf_window_v1.joblib"),
         "--log", str(log), "--follow", "--from-start", "--out", str(out)],
        stderr=subprocess.PIPE, text=True)

    def wait_for(n):
        deadline = time.time() + 30
        while time.time() < deadline:
            if out.exists() and sum(1 for _ in open(out)) >= n:
                break
            time.sleep(0.05)
        return sum(1 for _ in open(out)) if out.exists() else 0

    try:
        half = 190                                        # 9 full bundles, plus 10 flows part way
        with open(log, "a") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in scan[:half])
        assert wait_for(9) == 9
        log.rename(tmp_path / "conn.old.log")             # rotation
        with open(log, "w") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in scan[half:])
        assert wait_for(20) == 20                         # 400 flows = 20 bundles: none lost
    finally:
        proc.send_signal(signal.SIGTERM)                  # handled like Ctrl+C: summary printed
        err = proc.communicate(timeout=30)[1]
    assert {json.loads(l)["label"] for l in open(out)} == {"portscan"}
    assert "log rotations followed: 1" in err
    assert "bundles scored 20" in err
