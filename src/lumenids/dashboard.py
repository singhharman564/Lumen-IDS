"""A small web page that shows the alerts written by lumen-detect.

    lumen-detect --model models/rf_window_v1.joblib --log conn.log --follow --explain --out alerts.jsonl
    lumen-dashboard --alerts alerts.jsonl

Uses only the Python standard library. There is no login, so keep it on localhost
or inside the lab network.
"""
from __future__ import annotations

import argparse
import html
import json
import signal
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

MAX_BYTES = 4_000_000          # only the end of the alert file is read


def read_alerts(path, limit=200):
    """Return the last `limit` alerts of a JSON-lines file (oldest first)."""
    path = Path(path)
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            start = max(0, size - MAX_BYTES)
            fh.seek(start)
            data = fh.read()
    except FileNotFoundError:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    if start > 0 and lines:
        lines = lines[1:]                      # the first line may be cut in half
    alerts = []
    for line in lines[-limit:]:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:           # e.g. a line still being written
            continue
        if isinstance(rec, dict) and "label" in rec:
            alerts.append(rec)
    return alerts


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lumen IDS alerts</title>
<style>
:root {
  --bg: #eef1f6; --panel: #ffffff; --ink: #14213d; --muted: #566179; --line: #d6dce8;
  --focus: #2f6fd1; --live: #2e7d4f; --stale: #b3261e;
  --portscan: #2f6fd1; --dos: #b84e12; --bruteforce: #7e4fbd; --web: #a82d7d; --other: #566179;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #101a2a; --panel: #17253a; --ink: #e7edf7; --muted: #9db0cc; --line: #2a3b57;
    --focus: #7fb0ff; --live: #5fc58a; --stale: #ff8a80;
    --portscan: #6ba0f2; --dos: #ee8a4f; --bruteforce: #b690e6; --web: #e271b9; --other: #9db0cc;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
       font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
.wrap { max-width: 980px; margin: 0 auto; padding: 28px 20px 64px; }
header { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 6px 24px; }
h1 { margin: 0; font-size: 1.7rem; letter-spacing: -0.01em; }
.sub { margin: 2px 0 0; color: var(--muted); }
#status { margin: 0; color: var(--muted); font-size: .92rem; display: flex; align-items: center; gap: 8px; }
#dot { width: 10px; height: 10px; border-radius: 50%; background: var(--muted); flex: none; }
#status.live #dot { background: var(--live); animation: pulse 2s ease-out infinite; }
#status.stale #dot { background: var(--stale); }
@keyframes pulse { 0% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--live) 55%, transparent); }
                   80%, 100% { box-shadow: 0 0 0 9px transparent; } }
@media (prefers-reduced-motion: reduce) { #status.live #dot { animation: none; } }
#filters { display: flex; flex-wrap: wrap; gap: 8px; margin: 22px 0 14px; }
.chip { font: inherit; font-size: .95rem; color: var(--ink); background: var(--panel); cursor: pointer;
        border: 1px solid var(--line); border-radius: 999px; padding: 4px 14px 4px 12px;
        display: inline-flex; align-items: center; gap: 8px; }
.chip::before { content: ""; width: 10px; height: 10px; border-radius: 50%; background: var(--c); }
.chip .n { color: var(--muted); font-variant-numeric: tabular-nums; }
.chip[aria-pressed="true"] { border-color: var(--c); box-shadow: inset 0 0 0 1px var(--c); font-weight: 600; }
button:focus-visible, summary:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
#list { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.alert { background: var(--panel); border: 1px solid var(--line); border-left: 5px solid var(--c); border-radius: 6px; }
summary { list-style: none; cursor: pointer; padding: 14px 16px; display: grid;
          grid-template-columns: 9.5rem 1fr; gap: 4px 18px; }
summary::-webkit-details-marker { display: none; }
.when .time { font-size: .85rem; color: var(--muted); }
.when .src { font-weight: 600; font-variant-numeric: tabular-nums; }
.head { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; font-size: .9rem; }
.tag { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; color: var(--c); }
.swatch { width: 9px; height: 9px; border-radius: 2px; background: var(--c); }
.conf { color: var(--muted); }
.attack { color: var(--muted); font-size: .85rem; }
.attack a { color: inherit; text-underline-offset: 2px; }
.why { margin: 4px 0 0; font-family: Georgia, "Iowan Old Style", "Times New Roman", serif;
       font-size: 1.1rem; line-height: 1.45; max-width: 68ch; }
.evidence { padding: 2px 16px 16px calc(16px + 9.5rem + 18px); }
.evidence h3 { margin: 14px 0 6px; font-size: .95rem; }
.ev { display: grid; grid-template-columns: 15rem 1fr; gap: 2px 14px; align-items: center; margin: 8px 0; }
.legend { margin: 0 0 2px; font-size: .85rem; color: var(--muted); }
.ev-name { font-size: .92rem; }
.track { position: relative; height: 8px; background: var(--line); border-radius: 4px; }
.mark { position: absolute; top: -4px; width: 4px; height: 16px; transform: translateX(-50%); border-radius: 2px; }
.mark.this { background: var(--c); }
.mark.normal { background: var(--muted); }
.ev-num { grid-column: 2; font-size: .85rem; color: var(--muted); }
.feats { display: grid; grid-template-columns: max-content max-content; gap: 2px 18px; margin: 0; font-size: .9rem; }
.feats dt { color: var(--muted); } .feats dd { margin: 0; font-variant-numeric: tabular-nums; }
.timing { margin: 10px 0 0; font-size: .85rem; color: var(--muted); }
#empty { color: var(--muted); padding: 28px 4px; max-width: 60ch; }
#demo { margin: 14px 0 0; padding: 10px 14px; border: 1px solid var(--line); border-radius: 6px;
        background: var(--panel); color: var(--muted); font-size: .92rem; }
#status.demo #dot { background: var(--focus); }
#overview { margin: 22px 0 0; display: grid; gap: 10px; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
.stat, .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px; }
.stat .v { display: block; font-size: 1.45rem; font-weight: 650; line-height: 1.2; font-variant-numeric: tabular-nums; }
.stat .k { display: block; color: var(--muted); font-size: .85rem; }
.panels { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 10px; }
.panel h2 { margin: 0 0 8px; font-size: .95rem; }
#tl svg { width: 100%; height: 110px; display: block; }
.axis { display: flex; justify-content: space-between; gap: 8px; margin-top: 4px; font-size: .78rem; color: var(--muted); }
.legend-row { display: flex; flex-wrap: wrap; gap: 4px 14px; margin-top: 6px; font-size: .8rem; color: var(--muted); }
.legend-row span { display: inline-flex; align-items: center; gap: 6px; }
.legend-row span::before { content: ""; width: 9px; height: 9px; border-radius: 2px; background: var(--c); }
#src-list { margin: 0; padding: 0; list-style: none; display: grid; gap: 8px; }
#src-list li { display: grid; gap: 1px; font-size: .9rem; }
#src-list .ip { font-weight: 600; font-variant-numeric: tabular-nums; display: flex; justify-content: space-between; gap: 8px; }
#src-list .mix { color: var(--muted); font-size: .82rem; }
@media (max-width: 680px) {
  summary { grid-template-columns: 1fr; }
  .evidence { padding-left: 16px; }
  .ev { grid-template-columns: 1fr; }
  .ev-num { grid-column: 1; }
  .panels { grid-template-columns: 1fr; }
}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Lumen IDS</h1>
      <p class="sub" id="scope">Alerts, with the reason for each one</p>
    </div>
    <p id="status"><span id="dot"></span><span id="statustext">Connecting</span></p>
  </header>
  <p id="demo" hidden></p>
  <section id="overview" aria-label="Overview" hidden>
    <div class="stats">
      <div class="stat"><span class="v" id="s-alerts">0</span><span class="k">alerts shown</span></div>
      <div class="stat"><span class="v" id="s-sources">0</span><span class="k" id="s-sources-k">sources raising alerts</span></div>
      <div class="stat"><span class="v" id="s-top">-</span><span class="k" id="s-top-k">most common ATT&amp;CK technique</span></div>
      <div class="stat"><span class="v" id="s-span">-</span><span class="k">time covered</span></div>
    </div>
    <div class="panels">
      <div class="panel">
        <h2>Alerts over time</h2>
        <div id="tl"></div>
        <div class="axis"><span id="tl-start"></span><span id="tl-end"></span></div>
        <div class="legend-row" id="tl-legend"></div>
      </div>
      <div class="panel">
        <h2>Busiest sources</h2>
        <ol id="src-list"></ol>
      </div>
    </div>
  </section>
  <nav id="filters" aria-label="Filter alerts by type"></nav>
  <main>
    <ol id="list"></ol>
    <p id="empty" hidden></p>
  </main>
</div>
<script>
(function () {
"use strict";
const MEANINGS = {
  n_dst_ports: "distinct destination ports",
  n_dst_hosts: "distinct destination hosts",
  top_port_share: "share of flows to the most-used port",
  no_reply_share: "share of flows with no reply",
  mean_fwd_pkts: "average packets sent per flow",
  mean_bwd_pkts: "average packets received per flow"
};
const KNOWN = ["portscan", "dos", "bruteforce", "web"];
const opened = new Set();
let filter = "all", last = null, lastSig = "", lastOk = 0;
const STATIC = document.documentElement.getAttribute("data-static");
const NOTE = document.documentElement.getAttribute("data-note");
const SVG = "http://www.w3.org/2000/svg";

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}
function colour(label) { return KNOWN.indexOf(label) >= 0 ? "var(--" + label + ")" : "var(--other)"; }
function keyOf(a) { return a.time + "|" + a.src_ip + "|" + a.label; }
function num(v) { return typeof v === "number" ? String(Math.round(v * 1000) / 1000) : String(v); }
function when(t) {
  return new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}
function whyText(a) {
  const x = a.explanation;
  if (!x) return "Flagged as " + a.label + ". No explanation attached (start lumen-detect with --explain).";
  if (x.skipped) return "Flagged as " + a.label + ". Explanation skipped to keep up with a burst of alerts.";
  return x.summary;
}
function evidence(a) {
  const box = el("div", "evidence");
  const x = a.explanation;
  if (x && x.top_features && x.top_features.length) {
    box.append(el("h3", null, "What stood out"));
    box.append(el("p", "legend", "On each bar, the coloured mark is this alert and the grey mark is normal traffic."));
    for (const t of x.top_features) {
      const row = el("div", "ev");
      row.append(el("div", "ev-name", t.meaning || t.feature));
      const track = el("div", "track");
      track.setAttribute("aria-hidden", "true");
      const hasNormal = typeof t.normal_traffic === "number";
      const top = Math.max(t.value, hasNormal ? t.normal_traffic : 0, 1) * 1.15;
      if (hasNormal) {
        const m = el("span", "mark normal");
        m.style.left = (t.normal_traffic / top * 100) + "%";
        track.append(m);
      }
      const v = el("span", "mark this");
      v.style.left = (t.value / top * 100) + "%";
      track.append(v);
      row.append(track);
      row.append(el("div", "ev-num", "this alert " + num(t.value) +
        (hasNormal ? ", normal traffic " + num(t.normal_traffic) : "")));
      box.append(row);
    }
  }
  box.append(el("h3", null, "Measurements over " + (a.bundle_flows || 20) + " flows"));
  const dl = el("dl", "feats");
  for (const [name, value] of Object.entries(a.features || {})) {
    dl.append(el("dt", null, MEANINGS[name] || name), el("dd", null, num(value)));
  }
  box.append(dl);
  if (a.timing) {
    box.append(el("p", "timing", "Scored in " + num(a.timing.scoring_ms) + " ms, " +
      num(a.timing.delay_s) + " s after the flow started."));
  }
  return box;
}
function renderAlert(a) {
  const li = el("li", "alert");
  li.style.setProperty("--c", colour(a.label));
  const det = el("details");
  const k = keyOf(a);
  if (opened.has(k)) det.open = true;
  det.addEventListener("toggle", function () { if (det.open) opened.add(k); else opened.delete(k); });
  const sum = el("summary");
  const whenBox = el("div", "when");
  whenBox.append(el("div", "time", when(a.time)), el("div", "src", String(a.src_ip)));
  const main = el("div", "main");
  const head = el("div", "head");
  const tag = el("span", "tag");
  tag.append(el("i", "swatch"), document.createTextNode(String(a.label)));
  head.append(tag, el("span", "conf", Math.round((a.confidence || 0) * 100) + "% confident"));
  const t = a.attack;
  if (t && typeof t.url === "string" && t.url.indexOf("https://attack.mitre.org/") === 0) {
    const link = el("a", null, "MITRE ATT&CK " + t.id + " " + t.name);
    link.href = t.url; link.target = "_blank"; link.rel = "noopener noreferrer";
    const box = el("span", "attack");
    box.append(link);
    head.append(box);
  }
  main.append(head, el("p", "why", whyText(a)));
  sum.append(whenBox, main);
  det.append(sum, evidence(a));
  li.append(det);
  return li;
}
function renderFilters(counts, total) {
  const nav = document.getElementById("filters");
  nav.replaceChildren();
  const items = [["all", total]].concat(Object.keys(counts).sort().map(function (l) { return [l, counts[l]]; }));
  for (const [name, n] of items) {
    const b = el("button", "chip", name === "all" ? "All alerts" : name);
    b.type = "button";
    b.setAttribute("aria-pressed", String(filter === name));
    b.style.setProperty("--c", name === "all" ? "var(--ink)" : colour(name));
    b.append(el("span", "n", String(n)));
    b.addEventListener("click", function () { filter = name; render(last); });
    nav.append(b);
  }
}
function span(sec) {
  if (sec < 1) return "under 1 s";
  if (sec < 90) return Math.round(sec) + " s";
  if (sec < 5400) return Math.round(sec / 60) + " min";
  if (sec < 172800) return Math.round(sec / 3600) + " h";
  return Math.round(sec / 86400) + " days";
}
function overview(d) {
  const box = document.getElementById("overview");
  const alerts = d.alerts || [];
  box.hidden = alerts.length === 0;
  if (!alerts.length) return;
  const times = alerts.map(function (a) { return a.time; });
  const t0 = Math.min.apply(null, times), t1 = Math.max.apply(null, times);
  const bySrc = {}, byTech = {};
  for (const a of alerts) {
    const s = String(a.src_ip);
    bySrc[s] = bySrc[s] || { n: 0, labels: {} };
    bySrc[s].n += 1;
    bySrc[s].labels[a.label] = (bySrc[s].labels[a.label] || 0) + 1;
    const key = a.attack && a.attack.id ? a.attack.id : null;
    if (key) { byTech[key] = byTech[key] || { n: 0, name: a.attack.name }; byTech[key].n += 1; }
  }
  document.getElementById("s-alerts").textContent = String(d.shown);
  const nSrc = Object.keys(bySrc).length;
  document.getElementById("s-sources").textContent = String(nSrc);
  document.getElementById("s-sources-k").textContent = nSrc === 1 ? "source raising alerts" : "sources raising alerts";
  const techs = Object.keys(byTech).sort(function (x, y) { return byTech[y].n - byTech[x].n; });
  document.getElementById("s-top").textContent = techs.length ? techs[0] : "-";
  document.getElementById("s-top-k").textContent = techs.length ?
    byTech[techs[0]].name + ", " + byTech[techs[0]].n + " alerts" : "most common ATT&CK technique";
  document.getElementById("s-span").textContent = span(t1 - t0);

  const N = 40, width = 400, height = 110;
  const step = Math.max((t1 - t0) / N, 1e-9);
  const buckets = Array.from({ length: N }, function () { return {}; });
  for (const a of alerts) {
    const i = Math.min(N - 1, Math.floor((a.time - t0) / step));
    buckets[i][a.label] = (buckets[i][a.label] || 0) + 1;
  }
  const totals = buckets.map(function (b) { return Object.values(b).reduce(function (x, y) { return x + y; }, 0); });
  const peak = Math.max.apply(null, totals) || 1;
  const labels = KNOWN.filter(function (l) { return d.counts && d.counts[l]; })
    .concat(Object.keys(d.counts || {}).filter(function (l) { return KNOWN.indexOf(l) < 0; }));
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 " + width + " " + height);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Alerts over time: " + d.shown + " alerts, most in one slot " + peak);
  const bw = width / N;
  buckets.forEach(function (b, i) {
    let y = height;
    for (const l of labels) {
      const n = b[l] || 0;
      if (!n) continue;
      const h = n / peak * (height - 4);
      const r = document.createElementNS(SVG, "rect");
      r.setAttribute("x", String(i * bw + 0.5));
      r.setAttribute("width", String(Math.max(bw - 1.5, 1)));
      r.setAttribute("y", String(y - h));
      r.setAttribute("height", String(h));
      r.style.fill = colour(l);
      svg.append(r);
      y -= h;
    }
  });
  document.getElementById("tl").replaceChildren(svg);
  document.getElementById("tl-start").textContent = when(t0);
  document.getElementById("tl-end").textContent = when(t1);
  const legend = document.getElementById("tl-legend");
  legend.replaceChildren(...labels.map(function (l) {
    const sp = el("span", null, l + " " + d.counts[l]);
    sp.style.setProperty("--c", colour(l));
    return sp;
  }));

  const srcs = Object.keys(bySrc).sort(function (x, y) { return bySrc[y].n - bySrc[x].n; }).slice(0, 5);
  document.getElementById("src-list").replaceChildren(...srcs.map(function (s) {
    const li = el("li");
    const top = el("span", "ip");
    top.append(el("span", null, s), el("span", null, bySrc[s].n + " alerts"));
    const mix = Object.keys(bySrc[s].labels).sort(function (x, y) { return bySrc[s].labels[y] - bySrc[s].labels[x]; })
      .map(function (l) { return bySrc[s].labels[l] + " " + l; }).join(", ");
    li.append(top, el("span", "mix", mix));
    return li;
  }));
}
function render(d) {
  if (!d) return;
  overview(d);
  renderFilters(d.counts, d.shown);
  const alerts = d.alerts.filter(function (a) { return filter === "all" || a.label === filter; })
                         .sort(function (x, y) { return y.time - x.time; });
  document.getElementById("list").replaceChildren(...alerts.map(renderAlert));
  const empty = document.getElementById("empty");
  empty.hidden = alerts.length > 0;
  if (d.shown === 0) {
    empty.textContent = "No alerts yet. Start lumen-detect with --out " + d.file + " and this page fills in as alerts arrive.";
  } else {
    empty.textContent = "No alerts of this type in the latest " + d.shown + ".";
  }
  document.getElementById("scope").textContent =
    "Showing the latest " + d.shown + " alerts from " + d.file + ", with the reason for each one";
}
function status() {
  const s = document.getElementById("status");
  const t = document.getElementById("statustext");
  if (STATIC) { s.className = "demo"; t.textContent = lastOk ? "Snapshot, not live" : "Loading"; return; }
  if (!lastOk) { s.className = ""; t.textContent = "Connecting"; return; }
  const ago = Math.round((Date.now() - lastOk) / 1000);
  if (ago > 6) { s.className = "stale"; t.textContent = "No contact with the server for " + ago + " s"; }
  else { s.className = "live"; t.textContent = "Live, updated " + ago + " s ago"; }
}
async function refresh() {
  try {
    const r = await fetch(STATIC || "/api/alerts?limit=300", { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const d = await r.json();
    lastOk = Date.now();
    const sig = d.shown + "|" + (d.alerts.length ? d.alerts[d.alerts.length - 1].time : 0);
    last = d;
    if (sig !== lastSig) { lastSig = sig; render(d); }
  } catch (e) { /* the status line shows the lost connection */ }
  status();
}
if (NOTE) { const n = document.getElementById("demo"); n.textContent = NOTE; n.hidden = false; }
if (!STATIC) { setInterval(refresh, 2000); setInterval(status, 1000); }
refresh();
})();
</script>
</body>
</html>
"""

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'")


def alerts_payload(alerts_path, limit=200):
    """The JSON the page reads: the newest alerts plus a count per label."""
    alerts_path = Path(alerts_path)
    alerts = read_alerts(alerts_path, max(1, min(limit, 1000)))
    counts = {}
    for a in alerts:
        counts[str(a.get("label"))] = counts.get(str(a.get("label")), 0) + 1
    return {"file": alerts_path.name, "updated": time.time(), "shown": len(alerts),
            "counts": counts, "alerts": alerts}


def static_page(note=None, data_file="alerts.json"):
    """The dashboard page for a static web host: reads data_file once, no live updates."""
    attrs = f' data-static="{html.escape(data_file, quote=True)}"'
    if note:
        attrs += f' data-note="{html.escape(note, quote=True)}"'
    page = PAGE.replace('<html lang="en">', f'<html lang="en"{attrs}>', 1)
    meta = f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
    return page.replace('<meta charset="utf-8">', '<meta charset="utf-8">\n' + meta, 1)


def export_site(alerts_path, out_dir, note=None, limit=1000):
    """Write a read-only snapshot (index.html + alerts.json) that any static web host can serve."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    payload = alerts_payload(alerts_path, limit)
    (out / "alerts.json").write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    (out / "index.html").write_text(static_page(note), encoding="utf-8", newline="\n")
    return payload["shown"]


def make_server(alerts_path, host="127.0.0.1", port=8000):
    alerts_path = Path(alerts_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):      # keep the terminal quiet
            pass

        def _send(self, code, body, ctype):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                self._send(200, PAGE, "text/html; charset=utf-8")
            elif url.path == "/api/alerts":
                try:
                    limit = int(parse_qs(url.query).get("limit", ["200"])[0])
                except ValueError:
                    limit = 200
                body = json.dumps(alerts_payload(alerts_path, limit))
                self._send(200, body, "application/json")
            else:
                self._send(404, "not found", "text/plain; charset=utf-8")

    return ThreadingHTTPServer((host, port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Lumen IDS: show alerts in a web page")
    ap.add_argument("--alerts", required=True, help="alert file written by lumen-detect --out")
    ap.add_argument("--host", default="127.0.0.1",
                    help="address to listen on (use 0.0.0.0 to reach it from another machine)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--export", metavar="DIR",
                    help="write a read-only snapshot (index.html + alerts.json) to DIR and exit")
    ap.add_argument("--note", help="with --export: a line shown above the snapshot")
    args = ap.parse_args(argv)
    if args.export:
        n = export_site(args.alerts, args.export, args.note)
        print(f"wrote a snapshot of {n} alerts to {args.export}", file=sys.stderr)
        return 0
    server = make_server(args.alerts, args.host, args.port)

    def _sigterm(signum, frame):            # `docker stop` sends SIGTERM: stop like Ctrl+C
        raise KeyboardInterrupt
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _sigterm)
    shown = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
    print(f"Lumen IDS dashboard: http://{shown}:{args.port}  (reading {args.alerts}; Ctrl+C to stop)",
          file=sys.stderr)
    if args.host not in ("127.0.0.1", "localhost"):
        print("warning: there is no login; only use this inside the lab network", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
