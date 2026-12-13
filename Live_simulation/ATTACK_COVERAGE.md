# Attack Coverage: TON_IoT dataset vs CyberSentry vs Live Simulation

**Sources:**
- dataset audit: `analysis/dataset_attack_profiles.py` → `analysis/dataset_attack_profiles.json`, over the training CSV, SHA-256 `5d1cd899…54c8`;
- deployed model test results: `System Code/data/evaluation/ton_iot_evaluation.json` (VERIFIED);
- code inspection of `System Code/backend` and both apps.

## 1. What CyberSentry actually detects

| Capability | Supported? | Evidence |
|---|---|---|
| **Binary anomaly detection** (normal vs anomalous) | **Yes, the only one** | `inference_pipeline.predict()` returns an anomaly score, the trained threshold and `is_anomaly`; nothing else |
| Multi-class attack classification | **No** | No classifier or class output in any deployed artifact. `type` is dropped in preprocessing and never predicted |
| Attack-family identification | **No** | The all-in-one app looks for an `attack_type` field the pipeline never provides, then shows the generic "Confirmed Network Anomaly". `data_manager.traffic_counts` ("DoS/DDoS", "PortScan") is never updated |

**How a decision is made:**
- 18 flow statistics → log1p and scaling → MAD-GAN generator reconstruction → reconstruction error → 1-D Isolation Forest score.
- The flow is **anomalous** if the score > −0.12579 (equivalent reconstruction MSE ≈ 0.033).
- The DR-Score is a display value only.

**What the model sees:** only flow statistics:
- ports and protocol;
- duration;
- packets and bytes per direction;
- engineered rates, ratios and averages.

It **never sees payload content**, HTTP paths, credentials, DNS names or TCP flags. So the simulator reproduces flow shapes; payloads are inert markers.

**Live decision (dashboard)** = model decision + the live gate, all three of which must be satisfied:
- the flow has at least 5 packets;
- a 30-event calibration;
- 4 anomalous votes out of the flow's last 5 scoring events.

So a connection needs **at least 8 packets** before it can ever raise an alert.

## 2. Attack categories in the dataset

The `type` column has exactly **10 values**: 1 normal and 9 attack categories. The "test detection" figure is the share of held-out test records the deployed model flags as anomalous, offline.

| Dataset label (`type`) | Rows | Category | Network behaviour in the records (medians unless stated) | Protocols / ports | Test detection (offline) | Safe to simulate? | Observable by the live extractor? |
|---|---|---|---|---|---|---|---|
| `normal` | 50,000 | benign | 63% UDP (58% DNS); 77% no reply; 2 packets; 0 payload bytes; 0.4 ms | UDP/53, 5353, 5355, many high ports; 36% TCP | 5.45% flagged (= false-positive rate) | yes | yes |
| `scanning` | 20,000 | reconnaissance | 1 packet probes: 77% unanswered (S0), 20% refused; 999 distinct ports | TCP 97%, UDP 3% | 99.73% | yes | yes; but under 8 packets, so the live gate never alerts |
| `dos` | 20,000 | denial of service | 83% refused TCP; 1 packet each way; 90 target ports, 80 target hosts | TCP 93% (ports 53, 80, 22, 21, …), UDP/53 7% | 92.17% | yes, rate-limited | yes; under 8 packets |
| `ddos` | 20,000 | distributed DoS | short connections, 2 packets out / 1 back; 4 sources | TCP 74% to 80/443, UDP 26% DNS/53 | **82.64%** | yes, multi-source only on loopback | yes; under 8 packets for 92% |
| `backdoor` | 20,000 | backdoor/C2 | 99% refused TCP attempts; 1 packet each way; 3 sources | TCP to 8080 (51%) / 80 (48%) | 99.96% | yes (connection attempts only) | yes; under 8 packets |
| `password` | 20,000 | password guessing | complete short sessions: 5 packets each way, 155 B up / 651 B down; 23% refused | TCP: HTTP/80 69%, FTP/21 5% | 99.41% | yes (dummy values, lab service without accounts) | yes; 75% of records have 8 or more packets |
| `injection` | 20,000 | web injection | complete HTTP sessions: 5 up / 6 down packets, 256 B up / 2.1 KB down, 0.25 s | TCP/80 96%, UDP/53 4% | 99.57% | yes (inert markers; payload invisible to the model) | yes; 86% have 8 or more packets |
| `xss` | 20,000 | cross-site scripting | 56% single-packet openings; long requests in the tail | TCP/80 93%, UDP/53 7% | 98.77% | yes (inert markers) | yes; 76% under 8 packets |
| `ransomware` | 20,000 | ransomware | single mid-session packets (OTH 78%), 0 bytes | TCP/445 (SMB) 66%, 4444 12% | 99.46% | **no** (see §4) | n/a |
| `mitm` | 1,043 | man-in-the-middle | mixed DNS (53%), TLS (34%) sessions to 121 hosts; 6% ICMP | UDP 55%, TCP 40%, ICMP 6% | **71.76%** | **no** (see §4) | n/a |

Every category has been evaluated offline against the deployed model (the full test split). Live detection is a separate question, measured in `LIVE_DETECTION_VALIDATION.md`.

## 3. Attack coverage matrix

| Attack category | Dataset representation | Evaluated by MAD-GAN (offline) | Existing simulation (original script) | Live simulation feasibility | Implementation status |
|---|---|---|---|---|---|
| normal | 50,000 rows | yes: 5.45% falsely flagged | `baseline` (periodic HTTP) | safely simulatable | **Implemented, extended:** web browsing (refined `baseline`), DNS lookups, IoT telemetry (one-way UDP), file downloads, long session, ping |
| scanning | 20,000 | yes: 99.73% | `port_scan` (TCP connect scan, 1–1024, no rate limit) | safely simulatable | **Already simulated, refined:** TCP port scan (bounded, rate-limited, parallel). **Added:** UDP port probe |
| dos | 20,000 | yes: 92.17% | none (`burst` is closer to ddos) | missing but safely simulatable | **Newly implemented:** refused-connection flood; UDP part covered by the DNS-style UDP flood |
| ddos | 20,000 | yes: 82.64% | `burst` (concurrent HTTP GETs) | simulatable on one PC with loopback multi-source; a truly distributed version needs infrastructure | **Already simulated, refined:** HTTP request flood. **Added:** multi-source lab flood (127.0.0.x sources), DNS-style UDP flood |
| backdoor | 20,000 | yes: 99.96% | none | missing but safely simulatable (connection shape only) | **Newly implemented:** backdoor-style callback attempts (refused, beacon-like, to 8080/4444) |
| password | 20,000 | yes: 99.41% | none | missing but safely simulatable (dummy values, lab service) | **Newly implemented:** repeated login failures over HTTP or FTP-style |
| injection | 20,000 | yes: 99.57% | none | missing but safely simulatable (flow shape; inert markers) | **Newly implemented:** injection-pattern web requests |
| xss | 20,000 | yes: 98.77% | none | missing but safely simulatable (flow shape; inert markers) | **Newly implemented:** XSS-pattern web requests |
| ransomware | 20,000 | yes: 99.46% | none | **cannot be safely or meaningfully simulated** | Not implemented (§4) |
| mitm | 1,043 | yes: 71.76% | none | **requires additional infrastructure, and is unsafe on a shared network** | Not implemented (§4) |
| (no TON category) large transfer | none | no | `bigxfer` (concurrent large POSTs) | safely simulatable | **Already simulated, refined:** large outbound transfer (capped at 50 MB per connection, 200 MB per run). Kept as a volume test; not a dataset category |

**Live results** (`LIVE_DETECTION_VALIDATION.md`, 2 passes; inference and dashboard alerting reported separately):

| Category | Captured and features extracted | Scored by CyberSentry | Model: above trained threshold | **Dashboard alert from the simulation's own traffic** |
|---|---|---|---|---|
| normal (6 profiles) | all | 4 of 6 profiles (DNS and telemetry flows are under 5 packets) | 100% of scored events | **3 of 6 profiles alerted: false alarms** |
| scanning | all | port scan 1 of 60 flows; UDP probe none | 100% | **no** |
| dos | all | 42–49 of 60 flows | 100% | **no** |
| ddos | all | HTTP flood 30/30; multi-source 24/32; DNS flood 0 | 100% | **no** |
| backdoor | all | 16–18 of 20 | 100% | **no** |
| password | all | all | 100% | **no** |
| injection | all | all | 100% | **no** |
| xss | all | all | 100% | **no** |
| large transfer (no category) | all | yes | 100% | yes |

**Implication:**
- Every implemented category is **observable** by CyberSentry's extractor and model.
- **None is detected live** by the dashboard, because of the live gate, processing lag and the training-data mismatch.
- **Offline detection (§2) remains the valid evidence of what the model can detect.**

## 4. Categories not implemented, and why

| Category | Reason |
|---|---|
| ransomware | The attack is file encryption on the victim host. TON's records of it are single mid-session SMB/445 packets (OTH state, no handshake, 0 bytes). Ordinary sockets can't produce a lone mid-session packet without a handshake. Talking SMB to port 445 on Windows would interact with the real Windows file-sharing service. Neither is acceptable or meaningful for a lab demo. |
| mitm | Man-in-the-middle needs ARP or DNS spoofing to intercept other hosts' traffic. That is an attack on the network itself; it needs a second victim host and raw-packet tools, and isn't safe on any shared network. Generating "DNS and TLS-like traffic" and calling it MITM would misrepresent it. |

## 5. Original script vs now

| Original pattern | Problems found | Refined profile |
|---|---|---|
| `port_scan` | defaults to 1,024 ports, no rate limit, any target | `tcp_port_scan`: rate-limited, ≤ 1,024 ports, parallel probes bounded, lab targets only |
| `burst` | unbounded count and concurrency, any target | `http_request_flood`: ≤ 600 requests, ≤ 10 workers, ≤ 60/s |
| `bigxfer` | 20 MB × 3 by default, no total cap | `large_upload`: ≤ 50 MB per connection, ≤ 200 MB per run |
| `baseline` | fine, but HTTP only | `normal_web_browsing`, plus 5 more normal profiles |

All four original names still work as aliases in the refined `ids_test_traffic_gen.py`. The original is preserved, unchanged, in `original/`.
