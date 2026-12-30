# Lumen IDS

[![tests](https://github.com/singhharman564/Lumen-IDS/actions/workflows/tests.yml/badge.svg)](https://github.com/singhharman564/Lumen-IDS/actions/workflows/tests.yml)

**An open-source, network-based intrusion detector that explains every alert.**

Lumen IDS reads [Zeek](https://zeek.org) connection logs, groups each source's traffic
into bundles of 20 connections, and uses a Random Forest to label each bundle as
benign, port scan, denial of service, brute force or web attack. Every alert comes
with a plain-English reason built from SHAP values, for example:

> flagged as portscan mainly because distinct destination ports = 20 (normal traffic: 3);
> share of flows to the most-used port = 0.05 (normal traffic: 0.75);
> average packets sent per flow = 1 (normal traffic: 4.1)

Each alert also names its MITRE ATT&CK technique (for example T1046 Network Service Discovery
for a port scan). Alerts are written as JSON lines and shown in a small web dashboard.

**[See the dashboard online](https://singhharman564.github.io/Lumen-IDS/)**: a read-only
snapshot of the demo's 175 alerts, nothing to install.

![Lumen IDS dashboard showing port scan alerts with their explanations](docs/images/dashboard.png)

> Lumen IDS is a learning project by a cybersecurity student. It detects some attack
> types well and misses others; see [Limitations](#limitations) before relying on it.

## Try the demo (one command)

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker
Engine with Compose) and Git. No Zeek, lab or dataset is needed.

```
git clone https://github.com/singhharman564/Lumen-IDS.git
cd Lumen-IDS
docker compose up --build
```

Then open **http://localhost:8000**. The first build takes a minute or two.

The demo replays `demo/sample_conn.log`, real Zeek records from the author's isolated
lab: normal traffic, then a port scan, a SYN flood and an FTP brute-force run. It
plays at 10x speed and takes about two minutes. You should see about **175 alerts**
(97 port scan, 49 DoS, 29 brute force) and none during the normal traffic.

- Stop with `Ctrl+C`. Remove the demo's container and volume with `docker compose down -v`.
- Port 8000 already in use? Choose another one. In PowerShell:
  `$env:LUMEN_PORT=9000; docker compose up --build`. In bash:
  `LUMEN_PORT=9000 docker compose up --build`.
- The dashboard has no login, so Docker publishes it on `127.0.0.1` only.

## How it works

```mermaid
flowchart LR
    A[Network traffic] --> B[Zeek<br/>conn.log in JSON]
    B --> C[lumen-detect<br/>bundles of 20 flows per source IP]
    C --> D[Random Forest<br/>6 behaviour features]
    D --> E[SHAP explanation<br/>top 3 reasons]
    E --> F[alerts.jsonl]
    F --> G[lumen-dashboard<br/>web page]
```

1. **Zeek** turns packets into one record per connection (`conn.log`, JSON format).
2. **`lumen-detect`** keeps a buffer per source IP. When a source has 20 new
   connections, it computes six behaviour features for that bundle:

   | Feature | Meaning |
   |---|---|
   | `n_dst_ports` | distinct destination ports |
   | `n_dst_hosts` | distinct destination hosts |
   | `top_port_share` | share of flows to the most-used port |
   | `no_reply_share` | share of flows with no reply |
   | `mean_fwd_pkts` | average packets sent per flow |
   | `mean_bwd_pkts` | average packets received per flow |

3. A **Random Forest** (200 trees, trained on CIC-IDS2017) labels the bundle.
4. For every alert, **SHAP** finds the features that pushed the model toward that
   label and compares them with typical benign values. Identical bundles share one
   explanation, which keeps a long scan cheap to explain.
5. **`lumen-dashboard`** serves the alerts on a page that refreshes itself.

Why bundles instead of single connections? Models that scored 99% on single CIC-IDS2017
flows failed on real lab traffic, because one scan connection looks just like a
refused connection, and timing and byte counts differ between datasets. Behaviour
over 20 connections carries across much better. The full story is in
[docs/results.md](docs/results.md).

## Results

All lab attacks were run only inside an isolated VirtualBox network.

| Test | Result |
|---|---|
| CIC-IDS2017, time-ordered split | false alarm rate 0.82%, detection 91.8% (port scan 98.8%, DoS 90.1%, brute force 58.8%, web 59.4%) |
| Lab, normal traffic | 161 of 161 bundles correctly benign (0 false alarms) |
| Lab, port scan (nmap) | 3,274 of 3,277 bundles detected |
| Lab, SYN flood | 50 of 50 |
| Lab, FTP brute force (one login per connection) | 30 of 30 |
| Lab, hydra brute force | 0% detected |
| Lab, web attacks | 0 of 4 |
| Live on a Zeek sensor (nmap -sS -p 1-3000) | 149 of 150 bundles alerted; scoring median 57 ms |
| Memory on the sensor (1.6 GB VM) | detector 196 MB at peak, Zeek 260 MB; swap never used |
| UNSW-NB15, never trained on (cross-dataset) | false alarm rate 10.1%, detection 44.5% |

**Further experiments** (all in [docs/results.md](docs/results.md), notebooks 09 to 12):

- An **anomaly model** (Isolation Forest, trained on normal traffic only) caught 6.6% of CIC attacks at
  a 1% false alarm rate. It was the only model to flag the lab's web scan.
- On **UNSW-NB15**, 95% of the false alarms are UDP DNS lookups that look exactly like CIC's DoS
  bundles in all six features.
- **Adding the new network's normal traffic** to training did not fix that (14.6% to 14.4%), and
  **adding a UDP feature** removed the false alarms but also every UDP-based attack, because CIC-IDS2017
  has no UDP attacks to learn from. The released model is the original six-feature one.

Details, including the experiments that did not work, are in
[docs/results.md](docs/results.md).

## Limitations

- **Web attacks and hydra brute force are not detected** in the lab. Brute-force
  recall on CIC-IDS2017 is 58.8%.
- **A source needs 20 connections** before it is scored. Slow or tiny attacks may
  never fill a bundle, and leftover connections are not scored.
- **Does not transfer to a new network as is.** On UNSW-NB15 false alarms rose to 10.1% and
  detection fell to 44.5%. The model has never seen UDP-based attacks, and judges UDP traffic only by
  its shape, which flags busy DNS servers. Expect false alarms on networks that look different from
  CIC-IDS2017 and my lab.
- **About 5 s from connection start to alert** on the live sensor. Scoring itself takes
  under 0.1 s; the delay seems to happen before Zeek writes the line (not yet confirmed).
- It only detects; it does not block traffic. The dashboard has no login.

## Run it on your own Zeek logs

Python 3.12 or later is easiest: `docker/requirements.txt` pins the versions the model
was saved with (scikit-learn 1.9.1), and the pinned shap 0.54.1 needs Python 3.12.
On Python 3.11, install the same file without the shap line and then `pip install shap`.

```
python -m venv .venv
.venv/bin/pip install -r docker/requirements.txt     # Windows: .venv\Scripts\pip ...
.venv/bin/pip install -e .
```

Zeek must write JSON logs (`LogAscii::use_json=T`). Then:

```
# score a finished log
lumen-detect --model models/rf_window_v1.joblib --log conn.log --explain

# follow a log that Zeek is writing, and show the alerts in the browser
lumen-detect --model models/rf_window_v1.joblib --log conn.log --follow --explain --out alerts.jsonl
lumen-dashboard --alerts alerts.jsonl
```

For a full walk-through of watching your own network live (where to put the sensor, starting
Zeek, the dashboard over an SSH tunnel, a test scan and what to expect), see
**[docs/live-network.md](docs/live-network.md)**.

Only monitor networks you own or have permission to monitor.

## Project layout

| Path | Contents |
|---|---|
| `src/lumenids/` | `features.py`, `detect.py`, `explain.py`, `attack.py`, `dashboard.py`, `replay.py` |
| `models/rf_window_v1.joblib` | trained model, feature list and benign baseline |
| `demo/sample_conn.log` | lab traffic used by the Docker demo |
| `docker/`, `compose.yaml` | Docker image and the one-command demo |
| `notebooks/` | exploration, training and evaluation (01 to 12) |
| `tests/` | `pytest` tests |
| `docs/` | charter, data notes, feature mapping, results, live-network guide; `index.html` and `alerts.json` are the online demo |
| `scripts/build_demo_site.py` | rebuilds the online demo from `demo/sample_conn.log` |

Run the tests with `pytest -q`. They also run, with a Docker image build, on every push.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Security problems: see
[SECURITY.md](SECURITY.md).

## Roadmap (v2)

Ideas for the next version, in order of expected impact. Contributions are welcome.

1. **Read Zeek's application logs** (`http.log`, `ssh.log`, `ftp.log`) next to `conn.log`, to catch
   web attacks and brute-force tools such as hydra that connection counts alone cannot see.
2. **Train on more varied data**, including UDP-based attacks and lab attacks (for example
   CSE-CIC-IDS2018), so UDP traffic is judged properly.
3. **Score partial bundles after a time limit**, so slow attacks with fewer than 20 connections are
   still checked.
4. **Group alerts into incidents** (one port scan, one event) and add a login to the dashboard.

See [CHANGELOG.md](CHANGELOG.md) for what is in each release.

## License

[MIT](LICENSE)
