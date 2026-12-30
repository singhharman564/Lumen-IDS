# Run Lumen IDS on your live network

The [online demo](https://singhharman564.github.io/Lumen-IDS/) and the Docker demo replay a recorded
capture. This guide shows how to watch your own network live, with alerts appearing a few seconds
after the traffic happens.

> **Only monitor networks you own or have written permission to monitor.**

## How the parts fit

```
network traffic ──> Zeek (writes conn.log) ──> lumen-detect --follow ──> alerts.jsonl ──> lumen-dashboard
```

Zeek turns packets into one line per connection. Lumen IDS reads those lines as they are written,
groups them into bundles of 20 per source address, scores each bundle and writes an alert with its
reasons. The dashboard shows the alerts in a browser.

## 1. Choose a machine that can see the traffic

Zeek only sees packets that reach its network card, so the machine you choose decides what is
watched:

| Where you run it | What it sees |
|---|---|
| An ordinary computer | Its own traffic. Scans and brute-force attempts aimed at that machine are caught. |
| A machine on a switch's mirror (SPAN) port | Copies of all traffic through that switch. |
| The router or gateway, or a machine behind a network tap | Traffic in and out of the network. |

A small Linux machine or VM is enough: the author's sensor is an Ubuntu VM with 1.6 GB of RAM.
For a mirror port, give the sensor a second network card that only listens, and put it in
promiscuous mode.

## 2. Install Zeek and start it with JSON logs

Install Zeek from the [official packages](https://docs.zeek.org/en/master/install.html). Find the
name of the network card to watch with `ip a`, then start Zeek in a folder of its own:

```
mkdir -p ~/run && cd ~/run
sudo /opt/zeek/bin/zeek -i eth0 LogAscii::use_json=T
```

Replace `eth0` with your card's name. Zeek now writes `~/run/conn.log` and keeps adding to it.
Leave this terminal open. This is the simplest way to try it, and the one used in the author's lab.

**If Zeek is already running through `zeekctl`,** that works too. Make sure `local.zeek` loads
`policy/tuning/json-logs.zeek` (so the logs are JSON), and point the detector at the current log,
for example `--log /opt/zeek/logs/current/conn.log`. `zeekctl` moves that file away every hour and
starts a new one; the detector notices within a second, finishes the old file, carries on with the
new one, and prints `... was rotated; now reading the new file`. This is covered by the tests with
a simulated rotation; a long run under a real `zeekctl` has not been tested yet.

## 3. Install Lumen IDS

In a second terminal, with Python 3.12 or later:

```
git clone https://github.com/singhharman564/Lumen-IDS.git
cd Lumen-IDS
python3 -m venv .venv
.venv/bin/pip install -r docker/requirements.txt
.venv/bin/pip install -e .
```

`docker/requirements.txt` pins the library versions the model was saved with. On Python 3.11,
install that file without the `shap` line and then run `.venv/bin/pip install shap`.

## 4. Start the detector in live mode

```
.venv/bin/lumen-detect --model models/rf_window_v1.joblib --log ~/run/conn.log --follow --explain --out alerts.jsonl
```

- `--follow` keeps reading new lines as Zeek writes them. It starts at the end of the file; add
  `--from-start` to score what is already there first. If the log does not exist yet (Zeek creates
  it with the first finished connection), the detector says so and waits for it.
- `--explain` adds the plain-English reason (the three features that mattered most) to each alert.
- `--out` is the file the dashboard reads. It is started fresh each time the detector starts, so
  copy it first if you want to keep old alerts. Without `--out`, alerts are printed in the terminal.

When you stop it with Ctrl+C it prints a summary: connections read, bundles scored, alerts and
timings.

## 5. Open the dashboard

In a third terminal:

```
.venv/bin/lumen-dashboard --alerts alerts.jsonl
```

Open <http://127.0.0.1:8000> on the sensor. Use `--port` if 8000 is taken.

The dashboard has no login, so it only listens on the sensor itself. To view it from another
computer, use an SSH tunnel instead of opening it to the network:

```
ssh -N -L 8000:127.0.0.1:8000 user@sensor-address
```

Then open <http://127.0.0.1:8000> on that computer.

## 6. Check that it works

From another machine you own on the same network, scan the sensor:

```
nmap -sS -p 1-3000 <sensor address>
```

Port-scan alerts should appear on the dashboard within a few seconds, each with its reason and a
MITRE ATT&CK link (T1046). In the author's lab test, 149 of the 150 bundles from this scan raised
an alert, with a median of about 5 seconds from connection start to alert.

## What to expect

- **Some false alarms on a new network.** The model learned what normal traffic looks like from
  the CIC-IDS2017 dataset. On the UNSW-NB15 dataset, busy DNS servers looked like a denial of
  service and 10% of normal bundles were flagged. Look at the reasons before acting on an alert.
- **20 connections per source first.** A source with fewer than 20 connections is never scored.
- **Some attacks are missed.** Web attacks are mostly missed, as are some brute-force tools (the
  lab's Hydra runs went undetected), and attacks over UDP. See
  [Limitations](../README.md#limitations) and [results.md](results.md).
- **Alerts are a prompt to look, not proof.** Lumen IDS is a learning project, not a replacement
  for a maintained IDS such as Suricata or Zeek's own scripts.

## Stopping and cleaning up

Press Ctrl+C in each terminal: the dashboard, the detector, then Zeek. `alerts.jsonl` and
`~/run/conn.log` keep growing while they run, so delete or archive them when you are done.
