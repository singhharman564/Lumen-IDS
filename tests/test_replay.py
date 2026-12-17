import json

from lumenids.replay import replay


def _write_log(path, stamps):
    lines = ["#comment line"]
    for i, ts in enumerate(stamps):
        lines.append(json.dumps({"ts": ts, "id.orig_h": "10.10.10.10", "id.resp_p": 80 + i}))
    lines.append("not json")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_replay_keeps_fields_and_restamps(tmp_path):
    src, dst = tmp_path / "in.log", tmp_path / "out.log"
    _write_log(src, [100.0, 100.2, 100.2, 50.0])          # 50.0 = a second capture starting
    pauses = []
    n = replay(src, dst, speed=1.0, max_gap=0.5, sleep=pauses.append, clock=lambda: 1234.5)
    assert n == 4
    recs = [json.loads(l) for l in dst.read_text(encoding="utf-8").splitlines()]
    assert [r["id.resp_p"] for r in recs] == [80, 81, 82, 83]
    assert all(r["ts"] == 1234.5 for r in recs)
    assert [round(p, 3) for p in pauses] == [0.2, 0.5]     # same-time records: no pause


def test_replay_speed_and_cap(tmp_path):
    src, dst = tmp_path / "in.log", tmp_path / "out.log"
    _write_log(src, [0.0, 1.0, 100.0])
    pauses = []
    replay(src, dst, speed=4.0, max_gap=2.0, sleep=pauses.append)
    assert pauses == [0.25, 2.0]
