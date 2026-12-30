Lumen IDS — Random Forest Baseline Results



1\. Experimental setup



Dataset: CIC-IDS2017 MachineLearningCVE



Model: Random Forest



Train/test split: 70% training, 30% testing



Random state: 42



Stratification: Enabled



Evaluation: Five-class classification



The split is random, so results may be optimistic because similar flows from the same attacks can appear in both training and test sets.



2\. Results



Overall metrics



False alarm rate: 0.36% (1,985 of 558,225 benign test flows)



Attack detection rate: 99.46%



Per-class results



Class



Precision



Recall



Notes



Benign



FILL IN



FILL IN



Review confusion matrix



Brute force



FILL IN



FILL IN



Strong reported performance



DoS



FILL IN



FILL IN



Strong reported performance



PortScan



FILL IN



FILL IN



Strong reported performance



Web attacks



0.16



0.35



Weak performance



Note: Verify these figures against the final classification report generated after removing is\_attack from the model inputs.



3\. Web attack limitation



Web attack detection is weak. Of 627 web attack test flows, 217 were correctly classified, while 404 were classified as benign. The model also incorrectly classified 1,149 benign flows as web attacks.



The 11 flow-level features do not include HTTP payload content, which may limit the model's ability to distinguish web attacks from benign web traffic.



The project target of at least 90% recall for every attack family is not met for web attacks. This limitation must be reported honestly.



4\. False alarms and real-world base rates



The measured false alarm rate is below the project's 1% target on this test set. However, a real network may have a much larger proportion of benign traffic, so the real-world alert precision may be lower.



5\. Feature importance and leakage correction



An initial experiment included is\_attack, a label derived from family. This was target leakage. The model was retrained after removing is\_attack from the input features.



Record the final top features and the results of the ablation tests here after verification.



6\. Limitations and next steps



Random splitting may produce optimistic results.



Evaluate on separately captured lab traffic.



Test performance without syn\_count, rst\_count, and fin\_count.



Test performance without dst\_port.



Compare results using cross-dataset evaluation in Phase 4.



The model is an initial baseline and has not yet been demonstrated to generalise to unseen network environments.



\## 20-flow window model (rf\_window\_v1)

CIC test (split by time within each source): false alarm rate 0.82%,

attack detection 91.8%. Recall: portscan 98.8%, dos 90.1%,

bruteforce 58.8%, web 59.4% (only 32 test windows).



Lab captures (own Zeek data):

| Capture | Flows | Bundles | Correct |

|---|---|---|---|

| benign\_02 + benign\_03 | 3,247 | 161 | 100% benign |

| portscan\_01 | 65,554 | 3,277 | 99.8% |

| dos\_01 | 1,000 | 50 | 100% |

| bruteforce\_02 | 323 | 16 | 0% |

| web\_01 | 90 | 4 | 0% (too small to judge) |



Per-flow models failed on lab data; the window model fixed port scan and DoS.

Known gaps: brute force and web attacks.



\## Clean re-run of notebook 07 (restart and run all)

Bundle-level false alarm rate 0.82% (273 of 33,228 benign bundles).

Attack detection 91.83% (7,679 of 8,362 attack bundles).

Recall: portscan 98.8%, dos 90.1%, bruteforce 58.8%, web 59.4% (32 test bundles).

Notebook runs top to bottom and reproduces the earlier results.

## Lab test of the 20-flow window model (rf\_window\_v1)

|Capture|Bundles|Labelled correctly|
|-|-|-|
|benign\_02 + benign\_03|161|100%|
|portscan\_01|3,277|99.8%|
|dos\_01|50|100%|
|bruteforce\_03 (one login attempt per connection)|30|100%|
|bruteforce\_02 (first hydra run)|16|0%|
|web\_01|4|0%|

Per-flow models (A, B, C) detected almost none of the lab port scan.
Brute force is detected in one capture and missed in the other; cause not yet known.
Web attacks are not detected (only 4 lab bundles, 77 training bundles in CIC).

## Brute-force captures

|Capture|Bundles|Detected|
|-|-|-|
|bruteforce\_03 (one login attempt per connection)|30|100%|
|bruteforce\_02 (hydra)|16|0%|
|bruteforce\_hydra-01 (hydra re-run)|25|0%|

Hydra bundles carry about 18 packets sent and 17 received per flow, against
about 8.5 for the detected capture. The model's top two features are packet
counts, so hydra traffic likely falls outside what it learned. Not yet verified
against the full CIC brute-force distribution.

## Replay detector (lumen-detect) on lab captures

Same model (rf\_window\_v1) run as a command-line tool on each conn.log.
Results match notebook 07: portscan\_01 3,274 of 3,277 bundles, dos\_01 50 of 50,
bruteforce\_03 30 of 30, benign\_02 + benign\_03 0 alerts in 161 bundles.
Hydra captures and web\_01 are not detected (known limitations).
Whole portscan\_01 (65,554 flows) scored in 0.63 s in batch mode.
Live per-bundle latency not measured yet.

## Live test (sensor, Zeek live, nmap -sS -p 1-3000), after batching fix

3,019 flows, 150 bundles, 149 portscan alerts. Scoring median 57 ms (max 101 ms).
Flow start to alert: median 5.2 s, max 5.2 s; this is almost entirely before the
detector reads the line (likely Zeek log buffering, not yet confirmed).
Limitation: a source needs 20 flows before it is scored.
Charter criterion "score within 1 s of appearing in the log": met.

## Live dashboard test (14 Dec 2026)

Setup: Zeek 8.0.10 on the sensor VM, detector run with --follow --explain,
dashboard viewed on the host PC through an SSH tunnel. Attack from Kali:
nmap -sS -p 1-3000 against Metasploitable (inside the isolated lab).

|Measure|Result|
|-|-|
|Packets seen by Zeek|6,095, 0 dropped|
|Flows read|3,005, 0 skipped|
|Bundles scored|150|
|Alerts|149 (all portscan)|
|Scoring time|median 57 ms, max 119 ms|
|Flow start to alert|median 5.27 s, max 6.05 s|
|Explanations|3 calculated, 146 reused from cache|

Each alert appears in the dashboard with a plain-English reason and evidence
bars comparing the alert with normal traffic. Scoring meets the one-second
charter goal; the end-to-end delay of about 5 s occurs before the detector
reads the log line and is currently unexplained.

## Memory on the sensor (30 Dec 2026)

Same setup as the live dashboard test (detector run with --follow --explain, nmap -sS -p 1-3000
from Kali against Metasploitable), with a monitor logging `free -m` and each process's resident
memory (RSS) every 2 s. Sensor: Ubuntu VM, 2 CPU cores, 1,642 MB RAM, 2 GB swap.

|Measure|Idle (model and SHAP loaded)|Peak during the scan|
|-|-|-|
|Detector (lumen-detect)|193 MB|196 MB|
|Zeek|248 MB|260 MB|
|Whole sensor, used|755 MB (384 MB before Zeek and Lumen started)|877 MB|
|Whole sensor, available|885 MB|765 MB (lowest)|
|Swap used|0|0|

The scan gave the same detection result as the 14 Dec test: 3,002 flows, 150 bundles, 149
portscan alerts, scoring median 52 ms (max 217 ms), flow start to alert median 5.28 s (max
6.18 s), explanations 3 calculated and 146 reused from cache.

The detector's memory hardly grows under load: almost all of its 193 MB is Python, scikit-learn,
SHAP and the model, loaded once at start. Zeek and Lumen IDS together raised the sensor's memory
use by about 0.5 GB at peak, and swap was never used. This was measured on one 3,000-port scan;
longer or busier traffic has not been tested.

## Docker demo (18 Dec 2026)

One command (`docker compose up --build`) builds an image with the detector and the
dashboard and replays `demo/sample_conn.log`: real lab records from benign\_02,
the first 2,000 flows of portscan\_01, dos\_01 and bruteforce\_03 (3,850 flows).
`lumen-replay` writes the records at 10x speed with the timestamp set to the
current time; every other field is unchanged. No Zeek or lab is needed.
Tested on the host PC with Docker Desktop 4.102.0 (image build about 84 s the first time).

|Measure|Result|
|-|-|
|Flows read|3,850, 0 skipped|
|Bundles scored|191|
|Alerts|175 (97 portscan, 49 dos, 29 bruteforce), 0 in the benign part|
|Explanations|22 calculated, 153 reused from cache|
|Scoring time|median 28.6 ms, max 104 ms|
|Flow start to alert|median 0.06 s|

The alert counts match batch scoring of the same file. In the demo, the time
from flow start to alert is 0.06 s, against about 5 s on the live sensor. The
replay writes each line instantly, so this points to the live delay happening
before the line reaches conn.log (Zeek writes a connection only after it ends
or times out), not in the detector. Not yet confirmed on the sensor.

## Anomaly model: Isolation Forest (notebook 09, 19 Dec 2026)

Trained on normal (benign) CIC training bundles only, same six features (packet counts and host/port
counts log-transformed), same time split as notebook 07. Threshold set on the training bundles so that
1% of them are flagged. Saved as `models/iforest_window_v1.joblib` (not in git).

|Test bundles|Random Forest|Isolation Forest|Either model|
|-|-|-|-|
|CIC benign (false alarms)|0.82%|1.04%|1.86%|
|CIC all attacks (detected)|91.8%|6.6%|92.8%|
|CIC port scan / DoS / brute force / web|98.8 / 90.1 / 58.8 / 93.8%|0 / 9.6 / 0 / 0%|98.8 / 91.6 / 58.8 / 93.8%|
|Lab benign_02 + benign_03 (161)|0 alerts|1 alert|1 alert|
|Lab web\_01 (4)|0%|100%|100%|
|Lab hydra (bruteforce\_02, hydra-01)|0%|0%|0%|

Here "detected" means any attack label, so the Random Forest's web figure (93.8%) is higher than its
web recall (59.4%, correct label only).

Why it misses most CIC attacks: it does rank attacks above normal traffic (AUC 0.78 to 0.87), but CIC's
normal traffic has a long tail of unusual bundles. 687 normal training bundles look exactly like a scan
(one host, 19 or more ports, about one packet each), mostly servers such as 192.168.10.50 and CloudFront
52.84.x sending to clients' high ports, which suggests flows recorded in the reverse direction. The
Thursday-afternoon infiltration victim 192.168.10.8 also ran a real port scan (CIC's own description)
that is labelled BENIGN (4,164 bundles); retraining without that source (checked separately) still
caught 0% of port scans.

Decision: the Random Forest stays the detector. The Isolation Forest is the M4 comparison and an optional
second opinion; it is not switched on in the live tool. In the lab it is the only model that flags the
nikto web scan, which is worth noting for v2.

## Cross-dataset test: UNSW-NB15 (notebook 10, 19 Dec 2026)

The CIC-trained models were run, unchanged, on UNSW-NB15 (four full CSV files, 2,540,047 flows, from the
dataset author's SharePoint folder linked on the official page). Same 20-flow bundles per source IP in
time order: 126,982 bundles. Mapping: Normal = benign, Reconnaissance = portscan, DoS = dos; the other
UNSW categories have no CIC match and only count as detected or not.

|Measure|CIC test split|UNSW-NB15|
|-|-|-|
|False alarm rate (Random Forest)|0.82%|10.1% (11,236 of 111,109)|
|Attack detection (Random Forest)|91.8%|44.5% (7,059 of 15,873)|
|False alarm rate (Isolation Forest)|1.04%|30.9%|

|UNSW category|Bundles|Random Forest alerts|
|-|-|-|
|Generic|11,088|54.4%|
|Exploits|2,756|22.7%|
|Fuzzers|1,158|5.6%|
|DoS|638|53.4%|
|Reconnaissance|76|0%|
|Analysis|25|8.0%|

Where the false alarms come from: 98% of normal bundles from the UNSW server subnet 149.171.126.x are
flagged (10,645 of 10,858), almost all as DoS. These bundles send about 2 packets per flow to one host
and port with no reply, the shape of a SYN flood in CIC. Normal bundles from the client machines
59.166.0.x: 0 false alarms in 97,110. Without the server subnet the false alarm rate is 0.59%.

Normal traffic also looks different: a typical UNSW normal bundle reaches 13 ports on 8 hosts with
about 32 packets each way per flow, against 3 ports, 5 hosts and about 3 packets in CIC. UNSW's
reconnaissance bundles are not single-packet sweeps like nmap's, so none are caught.

Conclusion: the CIC result does not generalise as is. A new network needs its own normal traffic to
retrain or recalibrate the model. Data note: files 1 to 3 have 700,001 records each, 3 more in total
than the documented 2,540,044; this does not affect the results.

## Learning local normal traffic (notebook 11, 22 Dec 2026)

Idea: add a new network's own normal traffic to the training data as benign (no attacks needed). Fair test
on UNSW-NB15: local normal bundles from the first 30% of the capture (by start time), test only on the last
70%. CIC training bundles and Random Forest settings as in notebook 07.

|Model|Local normal bundles|UNSW false alarms (test period)|UNSW attack detection|
|-|-|-|-|
|v1 (CIC only)|0|14.56%|46.86%|
|+1% of local normal|370|14.56%|46.85%|
|+10%|3,702|14.43%|46.86%|
|+100%|37,019|14.35%|46.88%|

It did not help. About 95% of the false alarms come from UNSW server bundles that are identical in all six
features to 864 CIC training bundles labelled DoS (1 host, 1 port, 2 packets sent, none back). They are UDP
DNS queries to port 53 whose replies were not recorded (214,091 of 214,143 such flows are UDP); CIC's DoS
attacks are all TCP. Only 430 of these server bundles fell in the local period. CIC and lab results did not
change, except CIC web recall 59.4% to 46.9% (4 of 32 bundles).

Lesson: on UNSW the problem is missing information in the features (no protocol), not missing normal
traffic. Next experiment: a seventh feature, the share of UDP flows per bundle. Risk to check: CIC has no UDP
attacks, so the model may learn that UDP is always normal and miss a UDP flood. The models trained here are
not saved.

## A seventh feature: share of UDP flows (notebook 12, 22 Dec 2026)

Model v2 = v1 plus `udp_share` (share of a bundle's flows that use UDP), same bundles, settings and split.

|Test|v1|v2 (+udp_share)|
|-|-|-|
|CIC false alarms / detection|0.82% / 91.8%|0.85% / 91.9%|
|Lab captures|as before|identical to v1|
|UNSW false alarms|10.1%|0.32%|
|UNSW attack detection|44.5%|6.4%|
|UNSW mostly-UDP attack bundles (11,255)|53.8%|0%|

The UDP feature removes the UNSW false alarms but creates the blind spot we feared: not one CIC attack
bundle contains a UDP flow (74% of CIC normal bundles do), so v2 learns that UDP means normal. UNSW's
Generic attacks (mostly UDP) drop from 54% to 0%. v1's Generic detection and its DNS-server false alarms are
the same effect: v1 flags anything shaped like one-way UDP traffic.

Decision: the live tool keeps v1. v2 is saved as `models/rf_window_v2.joblib` (not in git) for reference.
Judging UDP traffic properly needs UDP attacks in the training data, which CIC-IDS2017 does not have; this
joins web attacks and hydra as future work.
