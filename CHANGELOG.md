# Changelog

## Unreleased

### Live mode
- `lumen-detect --follow` survives Zeek's log rotation (`zeekctl` replaces `conn.log` every hour):
  it reads the rest of the old file, switches to the new one and keeps flows that are part way to a
  bundle. A truncated log is read again from the top. The summary says how many rotations it followed
  (#24).
- `--follow` waits for a log that does not exist yet instead of stopping with an error; without
  `--follow`, a missing log is a one-line error and no longer empties the `--out` file.

### Integrations
- `integrations/wazuh/`: Wazuh rules for Lumen alerts (a level and ATT&CK technique per attack family,
  plus a level-12 alert when one source raises 10 alerts in 2 minutes), the `localfile` block, sample
  alerts and `test_rules.sh`, checked against Wazuh 4.14.8 (#25, in progress).

### Docs
- Memory measured on the 1.6 GB sensor during a live scan: detector 196 MB at peak, Zeek 260 MB, no swap
  (`docs/results.md`, README results table).

## 1.1.0 (December 2026)

Dashboard overview, a live online demo and a guide to running Lumen IDS on your own network.
Detection and the model are unchanged from 1.0.0.

### Dashboard
- Overview at the top: alerts shown, sources, the most common ATT&CK technique, the time covered,
  an alerts-over-time chart coloured by attack type, and the five busiest sources.
- `lumen-dashboard --export DIR` writes a read-only snapshot (`index.html` and `alerts.json`) that any
  static web host can serve.
- Online demo on GitHub Pages, built by `scripts/build_demo_site.py` from the sample capture.

### Docs
- `docs/live-network.md`: step-by-step guide to running Lumen IDS live on your own network.

## 1.0.0 (December 2026)

First public release.

### Detection
- Random Forest (200 trees) trained on CIC-IDS2017, scoring bundles of 20 connections per source IP with
  six behaviour features: distinct ports, distinct hosts, share of the most-used port, share with no reply,
  and average packets sent and received.
- Four attack families: port scan, brute force, denial of service and web attacks.
- `lumen-detect` scores a finished Zeek `conn.log` or follows a live one, with timings per bundle.

### Explanations
- Every alert explains itself: the three features that mattered most (SHAP), compared with normal traffic,
  in one plain-English sentence. Identical bundles share one explanation.
- Every alert names its MITRE ATT&CK technique (T1046, T1110, T1499 or T1190), linked to MITRE's page.

### Dashboard and demo
- `lumen-dashboard`: a self-refreshing alert page with filters, evidence bars and strict security headers;
  listens on 127.0.0.1 by default.
- One-command Docker demo (`docker compose up --build`) that replays real lab traffic with `lumen-replay`.

### Evaluation (docs/results.md, notebooks 01 to 12)
- CIC-IDS2017 time-ordered split: 0.82% false alarms, 91.8% of attacks detected.
- Own isolated lab and a live Zeek sensor: port scan, DoS and simple brute force detected; hydra and web
  attacks missed.
- Isolation Forest anomaly model, UNSW-NB15 cross-dataset test (10.1% false alarms, 44.5% detection), and
  two improvement experiments (local normal traffic, a UDP feature) with their honest negative results.

### Project
- 17 automated tests; GitHub Actions runs them and builds the Docker image on every push.
- CONTRIBUTING, SECURITY policy and issue templates.

### Known limitations
- Misses web attacks, hydra brute force and UDP-based attacks; does not transfer to a new network as is;
  needs 20 connections per source; about 5 s from connection start to alert on the live sensor.
