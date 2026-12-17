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
