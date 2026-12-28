import json
import threading
import urllib.error
import urllib.request

import pytest

from lumenids.dashboard import make_server, read_alerts


def _alert(i, label="portscan"):
    return {"time": 1.79e9 + i, "src_ip": "10.10.10.10", "label": label, "confidence": 0.9,
            "bundle_flows": 20, "features": {"n_dst_ports": 20}}


@pytest.fixture
def served(tmp_path):
    path = tmp_path / "alerts.jsonl"
    server = make_server(path, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, dict(r.headers), r.read().decode("utf-8")


def test_missing_file_gives_an_empty_list(served):
    _path, base = served
    status, _h, body = _get(base + "/api/alerts")
    data = json.loads(body)
    assert status == 200 and data["alerts"] == [] and data["counts"] == {} and data["shown"] == 0


def test_bad_and_partial_lines_are_skipped_and_counted(served):
    path, base = served
    lines = [json.dumps(_alert(0)), "not json", json.dumps(_alert(1, "dos")),
             json.dumps(_alert(2)), '{"time": 1, "label": "dos", "src_']      # last line still being written
    path.write_text("\n".join(lines))
    data = json.loads(_get(base + "/api/alerts")[2])
    assert data["shown"] == 3
    assert data["counts"] == {"portscan": 2, "dos": 1}
    assert data["file"] == "alerts.jsonl"


def test_limit_returns_the_newest_alerts(served):
    path, base = served
    path.write_text("\n".join(json.dumps(_alert(i)) for i in range(50)) + "\n")
    data = json.loads(_get(base + "/api/alerts?limit=10")[2])
    assert [a["time"] for a in data["alerts"]] == [1.79e9 + i for i in range(40, 50)]


def test_page_and_security_headers(served):
    _path, base = served
    status, headers, body = _get(base + "/")
    assert status == 200 and "Lumen IDS" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_unknown_path_is_404(served):
    _path, base = served
    with pytest.raises(urllib.error.HTTPError) as err:
        _get(base + "/etc/passwd")
    assert err.value.code == 404


def test_read_alerts_only_reads_the_end_of_a_big_file(tmp_path):
    path = tmp_path / "big.jsonl"
    path.write_text("\n".join(json.dumps(_alert(i)) for i in range(60000)) + "\n")
    got = read_alerts(path, 5)
    assert [a["time"] for a in got] == [1.79e9 + i for i in range(59995, 60000)]


def test_page_has_the_overview_panel(served):
    _path, base = served
    body = _get(base + "/")[2]
    for part in ['id="overview"', 'id="tl"', 'id="src-list"', "Alerts over time", "Busiest sources"]:
        assert part in body


def test_export_writes_a_static_snapshot(tmp_path):
    from lumenids.dashboard import export_site
    src = tmp_path / "alerts.jsonl"
    src.write_text("\n".join(json.dumps(_alert(i, "dos" if i % 2 else "portscan")) for i in range(6)) + "\n")
    out = tmp_path / "site"
    assert export_site(src, out, note='Demo <b>"note"</b>') == 6
    data = json.loads((out / "alerts.json").read_text())
    assert data["shown"] == 6 and data["counts"] == {"portscan": 3, "dos": 3}
    page = (out / "index.html").read_text()
    assert 'data-static="alerts.json"' in page
    assert "&lt;b&gt;&quot;note&quot;&lt;/b&gt;" in page and "<b>" not in page.split("<body>")[0]
    assert '<meta http-equiv="Content-Security-Policy"' in page
