# Live Detection Validation: CyberSentry vs the Live Simulation

**Date:** 2026-11-19. **PC:** Windows 11, Npcap. **Interface:** "Loopback Pseudo-Interface 1". **Target:** 127.0.0.1, with lab services on the dataset ports (HTTP 80, FTP 21, DNS 53).

**CyberSentry under test:** unmodified (`System Code/backend/live_sniffer_ids.py`, deployed model, trained threshold −0.12579).

**Raw evidence** (`validation/results/`):

| File | What it measured |
|---|---|
| `live_validation_20261119_214352.json` | 18 profile runs × 2 passes |
| `alert_trace_20261119_215015.json` | per-event alert pipeline |
| `latency_probe_*.json` | stage timing, backlog, drops |
| `dashboard_check_*.json` | the real `dashboard.py` window |

## 0. Summary
- **Simulator → CyberSentry capture works.**
  - Every profile's traffic reached the monitored adapter.
  - When CyberSentry's own code processed those packets, every flow was extracted with valid 18-feature vectors.
- **Inference works, but it doesn't discriminate here.**
  - Every scored event, attack-like and normal alike, is above the trained threshold.
  - Simulated attacks and ordinary simulated traffic get overlapping scores (medians 0.02–0.15). This is the training-data mismatch already documented for laptop traffic.
- **Dashboard alerting does not work as live detection, for three independent reasons:**
  1. **The live gate suppresses detections.**
     - The 30-event calibration raises the threshold above most scores.
     - The 4-of-5 vote needs at least 8 packets per flow, so scans, refused floods, backdoor callbacks, telemetry and UDP floods can never alert.
     - The only alerts went to long, high-volume flows: two **normal** downloads, a normal long session, a normal ping, and the large upload.
  2. **Real-time processing can't keep up.** About 4.8 packets/s against 6–9 packets/s of background loopback traffic alone. The lag grows without bound, and packets still queued when monitoring stops are discarded.
  3. **In the real dashboard, the alerts shown came from other programs' loopback connections, not from the simulation.** The simulation's flows were never displayed within the observation window.
- **Conclusion:** **no simulation profile is "successfully detected live".** The results below report inference and dashboard alerting separately, as required.

## 1. Measurement categories (kept separate throughout)

| Term | Meaning |
|---|---|
| **Generated** | what the simulator sent during this run (its own counters and per-flow ground-truth records) |
| **On adapter** | packets and flows of *this run* seen by an independent capture on the monitored interface (matched by exact 5-tuple) |
| **Live, real time** | whether CyberSentry's running sniffer reached this run's flows *during* the run |
| **CyberSentry on captured packets** | this run's captured packets (after a normal warm-up), fed in capture order to a fresh CyberSentry `LiveNetworkIDS.packet_callback` (same code, model and gate, no backlog): extraction, scoring events, gate decisions, dashboard rows |
| **Analysis (final flow)** | the model applied once to each flow's final feature vector. **CyberSentry never does this.** It's shown only to separate model behaviour from gate behaviour |
| **Historical / background** | flows that existed before the run or belong to other programs (excluded from every per-profile figure) |

**"Detected as anomalous" is split into:**
- **Model:** score above the trained threshold;
- **Dashboard:** a gate-confirmed ANOMALY row.

Only the dashboard column is live detection.

## 2. Validation table (pass 1 / pass 2)

| Simulation (ground truth) | Traffic generated (flows) | On adapter | Captured by CyberSentry in real time | Features extracted (valid) | Anomaly score produced (flows scored / events) | Model: events above trained threshold | **Dashboard alert (flows)** | Analysis: final flows flagged |
|---|---|---|---|---|---|---|---|---|
| Web browsing (normal) | 10 / 10 | 10 / 10 | no (backlog) | 10 / 10 | 10 flows / 90 events | 100% / 100% | **0 / 0** | 10/10 |
| DNS-style lookups (normal) | 20 / 20 | 20 / 20 | no | 20 / 20 | **0** (2 packets per flow) | n/a | **0 / 0** | 0/20 |
| IoT telemetry (normal) | 30 / 30 | 30 / 30 | no | 30 / 30 | **0** (1 packet per flow) | n/a | **0 / 0** | 30/30 |
| File downloads (normal) | 2 / 2 | 2 / 2 | no | 2 / 2 | 2 / 29–30 | 100% | **2 / 2** (false alarm) | 2/2 |
| Long session (normal) | 1 / 1 | 1 / 1 | no | 1 / 1 | 1 / 67 | 100% | **1 / 1** (false alarm) | 1/1 |
| Ping (normal) | 1 / 1 | 1 / 1 | no (see §4.2) | 1 / 1 | 1 / 4 | 100% | **1 / 1** (false alarm) | 1/1 |
| TCP port scan (scanning) | 60 / 60 | 60 / 60 | no | 60 / 60 | 1 / 3 | 100% | **0 / 0** | 60/60 |
| UDP port probe (scanning) | 41 / 41 | 41 / 41 | no | 41 / 41 | **0** | n/a | **0 / 0** | 1/41 |
| Refused-connection flood (dos) | 60 / 60 | 60 / 60 | no | 60 / 60 | 49 / 98 · 42 / 84 | 100% | **0 / 0** | 60/60 |
| Backdoor callbacks (backdoor) | 20 / 20 | 20 / 20 | no | 20 / 20 | 18 / 36 · 16 / 32 | 100% | **0 / 0** | 20/20 |
| Password guessing, HTTP (password) | 20 / 20 | 20 / 20 | no | 20 / 20 | 20 / 220 | 100% | **0 / 0** | 20/20 |
| Password guessing, FTP (password) | 15 / 15 | 15 / 15 | no | 15 / 15 | 15 / 254–255 | 100% | **0 / 0** | 15/15 |
| HTTP request flood (ddos) | 30 / 30 | 30 / 30 | no | 30 / 30 | 30 / 270 | 100% | **0 / 0** | 30/30 |
| Multi-source flood (ddos) | 32 / 32 | 32 / 32 | no | 32 / 32 | 24 / 216 | 100% | **0 / 0** | 24/32 |
| DNS-style UDP flood (ddos) | 100 / 100 | 100 / 100 | no | 100 / 100 | **0** (2 packets per flow) | n/a | **0 / 0** | 0/100 |
| Large upload (volume test) | 1 / 1 | 1 / 1 | no | 1 / 1 | 1 / 40 | 100% | **1 / 1** | 1/1 |
| Injection pattern (injection) | 20 / 20 | 20 / 20 | no | 20 / 20 | 20 / 180 | 100% | **0 / 0** | 20/20 |
| XSS pattern (xss) | 20 / 20 | 20 / 20 | no | 20 / 20 | 20 / 120 | 100% | **0 / 0** | 20/20 |

**Reading the table:**
- **Live detection rate of attack-like profiles: 1 of 12** (only the large upload, which isn't a dataset category).
- **False-alarm rate on normal profiles: 3 of 6** (downloads, long session, ping).
- **The model** scored every scored event above the trained threshold, for normal and attack-like traffic alike.
- **The one model "normal" signal** is the analysis column: DNS lookups, the DNS flood and almost all UDP probes look like TON_IoT normal. CyberSentry never scores those flows live, because they're under 5 packets.

## 3. Alert pipeline: where detections are lost (alert trace)

Each profile was run after normal warm-up traffic ("warm", the realistic order), and alone right after switching On ("cold"). The counterfactual row is analysis only (same gate with calibration disabled), to separate the calibration's effect from the vote's.

| Profile | Packets/flow | Raw score (min / median / max) | Model: above trained threshold | Live threshold after warm-up | Above live threshold | Flows reaching 4-of-5 votes | Gate ANOMALY events | **Dashboard alerts** | Cold start | Calibration off (analysis) |
|---|---|---|---|---|---|---|---|---|---|---|
| Web browsing (normal) | 13 | 0.022 / 0.031 / 0.102 | 90 / 90 | 0.077 | 10 / 90 | 0 (max votes 1) | 0 | **0** | 0 (calibrated on the profile itself: threshold 0.111) | 10 / 10 flows |
| IoT telemetry (normal) | 1 | n/a | n/a: **0 inference calls** | 0.077 | n/a | n/a | 0 | **0** | 0 | 0 / 0 |
| Backdoor callbacks | 4–6 | 0.080 / 0.102 / 0.102 | 12 / 12 | 0.077 | **12 / 12** | 0 (max 2 events per flow) | 0 | **0** | 0 (never calibrated) | **0 / 6** |
| Password guessing | 15 | 0.029 / 0.036 / 0.110 | 220 / 220 | 0.077 | 60 / 220 | 0 (max votes 3) | 0 | **0** | 0 (threshold 0.119) | 20 / 20 |
| File downloads (normal) | 18–19 | 0.031 / 0.154 / 0.165 | 29 / 29 | 0.077 | 25 / 29 | 2 | 17 | **2 flows** | 0 (all 29 events still calibrating) | 2 / 2 |
| TCP port scan | 2–7 | 0.067 / 0.071 / 0.105 | 3 / 3 | 0.077 | 1 / 3 | 0 (max 3 events per flow) | 0 | **0** | 0 | 0 / 1 |

**Where each detection is suppressed:**

| Cause | Profiles affected | Mechanism |
|---|---|---|
| **Live calibration** (gate step 1) | password guessing, web browsing, injection, XSS, HTTP floods | Live threshold = 95th percentile of the first 30 live scores + 0.01. Normal warm-up traffic already scores 0.03–0.08, so it lands at ≈ 0.07–0.08: inside the range of the attack-like scores. Most events fall below it, no flow collects 4 votes, and with calibration off every flow would alert. |
| **Packet minimum and vote** (gate step 2) | backdoor, port scan, refused flood, multi-source flood | Every event passes even the calibrated threshold (backdoor 12/12), but a flow is scored only from packet 5 and needs 4 anomalous votes in its last 5 events. That takes at least 8 packets. Loopback refused connections are 4–6 packets, so it's impossible even with calibration off (0/6). |
| **Never submitted to inference** | telemetry, DNS lookups, DNS flood, UDP probe | 1–2 packets per flow; the 5-packet minimum in `packet_callback` returns before the model is called. Captured and present in CyberSentry's extractor, but **never scored**. CyberSentry has no flow-finalisation step, so these flows are never evaluated at all. |
| **Cold start** | everything in its first 30 events | Events during calibration are forced NORMAL ("CALIBRATING"). If the profile is the first traffic, it calibrates the threshold on itself. |
| **Secondary dashboard threshold or aggregation** | none found | Neither app adds a condition. `dashboard.py` displays the gate's `data_store` rows; the all-in-one app queues `result["is_anomaly"]` (post-gate) and counts it. |

**Web-browsing "false positives":**
- **Genuine model false positives:** 90/90 events above the trained threshold.
- **Hidden by calibration:** only 10/90 exceeded the calibrated threshold, and no flow reached 4 votes.
- **No discrepancy between the raw scores and the alert logic:** the gate behaves as coded.
- **Score overlap:** web-browsing scores (median 0.031) overlap password-guessing scores (0.036).

**Telemetry discrepancy:**
- Captured (30/30 on the adapter) and present in CyberSentry's extractor (30 flows).
- **Not finalised:** no such step exists.
- **Not submitted for inference:** 0 calls, because of the 5-packet minimum, which is a filtering condition.
- Not processed by a different path either.
- The earlier "30/30 flagged" was the analysis column only, and is **not** a live result.

## 4. Reproducibility (pass 1 vs pass 2)

### 4.1 Identical
Every generated count, on-adapter count, extracted and valid flow count, model decision and dashboard alert count, and every final-flow result, is the same in both passes. Score medians differ by at most 0.007.

### 4.2 ICMP loopback flow-key collision (measurement artefact)
- CyberSentry keys ICMP flows with ports 0, so **all** ICMP between 127.0.0.1 and 127.0.0.1 is one flow key. That covers echo requests, replies, and the "port unreachable" messages caused by UDP probes and DNS floods.
- In pass 2, "live reached = 1" for the ping profile matched packets of **pass 1's** ping (and of earlier unreachables), still in CyberSentry's backlog.
- **It is not evidence that the second ping run was processed.**
- The ping row's live column is therefore reported as "no" for both passes.

### 4.3 Timing-dependent TCP counts
- Refused-flood flows that reached 5 packets: 49 vs 42. Backdoor: 18 vs 16.
- On a refused connection, Windows retries the SYN up to twice, about 0.5 s apart. Each retry adds a SYN/RST pair, so the same attempt is 4 or 6 packets depending on timing.
- The model decision on every scored event is identical (100% above the threshold in both passes), and no flow reached the 8 packets needed for an alert.
- **The differing counts are packet-count variation, not inconsistent model behaviour.**

## 5. Live latency (latency probe; CyberSentry running alone)

**Where the time goes,** per packet inside CyberSentry's capture callback:

| Stage | Mean | Notes |
|---|---|---|
| Queue wait (capture → handling starts) | ≈ total latency | packets wait in the capture buffer |
| Flow extraction | < 1 ms | |
| **MAD-GAN inference** (generator + discriminator + Isolation Forest) | **191 ms** (p95 207 ms, max 667 ms) | per scored packet; 64% of packets are scored |
| Live gate | < 1 ms | |
| `data_store` write | < 1 ms | |
| Dashboard refresh | 0.25 s / 1 s polling | not a cause |

**Cause:** inference runs **synchronously inside the packet-capture callback, once per packet** of every flow with 5 or more packets. That caps throughput at about 5.2 scored packets/s; measured 4.8–4.9 packets/s overall. Packets wait in the capture buffer meanwhile.

**Latency by traffic volume:**

| Phase | Arrival | Mean latency | Max latency |
|---|---|---|---|
| Idle (other programs only) | 6.2 pkt/s | 7.3 s | 14.1 s |
| Low (web browsing) | 20.2 pkt/s | 24.3 s | 37.2 s |
| High (HTTP flood) | 390 pkt/s | 88.4 s | 140.1 s |
| High (port scan) | 34.7 pkt/s | 140.0 s | 141.1 s |

**Latency increases with traffic volume:** yes.

**Backlog over time** (10 s timeline): the backlog grew from 0 to 1,379 packets during the simulation and kept growing afterwards (1,602 packets at t = 210 s). The lag rose about 1 s per second.

**Event integrity:**

| Question | Result |
|---|---|
| Processed in order? | yes |
| Dropped while monitoring runs? | **none observed.** Every packet captured in each simulation phase was eventually handled: 373/373, 228/228, 790/790, 452/452 |
| Eventually processed? | the simulation's own backlog was cleared **140 s** after it stopped |
| Does monitoring recover? | **no.** Background loopback traffic (8.75 pkt/s) exceeds the processing rate, so the lag keeps rising |
| Left pending? | **yes.** When monitoring was switched Off, **1,232** captured packets (latency probe) and **1,356** (dashboard check) had not been handled; they're discarded with the capture |
| Never submitted? | 678 of 1,858 handled packets (36%) belonged to flows still under 5 packets: by design never scored |

**In the full two-pass validation run** (two CyberSentry instances sharing the CPU), the real-time instance processed 8,292 of 23,998 packets in 32 minutes and was **1,182 s** behind at the end.

## 6. Storage and display limits (separate from the backlog)

| Limit | Where | Effect | Measured |
|---|---|---|---|
| `data_store.logs` keeps the newest **100** rows | `backend/data_manager.py` | rows **processed, then overwritten** | latency probe: 1,180 rows written, 100 retained, **1,080 overwritten**; `stats` totals are kept (1,008 normal / 172 anomaly) |
| Alert panel and trend use the last **40** decisions | `dashboard.py` (`session_decisions`) | alerts **processed, but excluded from the panel** once 40 newer decisions arrive | by code |
| Anomaly table shows the newest **3** ANOMALY rows of the 100 | `dashboard.py` | older alerts excluded from the table | by code |
| All-in-one app: 10 recent packets, 10 recent anomalies, flagged table 5,000 | `CyberSentry_single.py` | same, with different caps; its UI queue is unbounded and drained every 250 ms | by code |

**Classification of what happened to events:**

| Category | Where it applies | Size |
|---|---|---|
| Still waiting for processing | the capture buffer during a backlog | §5 |
| Never submitted | flows under 5 packets | §5 |
| Processed but overwritten | `data_store.logs` | above |
| Processed but excluded from the dashboard | NORMAL gate decisions (shown as NORMAL rows, never as alerts); anomalies outside the 3-row table or 40-decision panel | by code |

## 7. Real dashboard check (`frontend/dashboard.py`, `validation/dashboard_check.py`)

**Setup:** the app was opened on the Dashboard; "Loopback Pseudo-Interface 1" was selected with the app's own selector, and **On** clicked (its own handler). The capture state went ON.

| Phase | Result |
|---|---|
| Idle, 60 s | 7.2 packets/s arrived, 4.8 processed; lag 25 s |
| File downloads (normal) + 240 s | Dashboard "1,206 ANOMALY DECISIONS", "ANOMALY DETECTED". **0 rows from this simulation** in the retained 100; lag 73 s |
| Password guessing + 240 s | "2,114 ANOMALY DECISIONS". **0 rows from this simulation**; lag 166 s |

- **Every displayed alert came from two pre-existing loopback connections between other programs** (ports 49292↔49293 and 49297↔49298).
- Those long-lived flows pass the 4-of-5 vote easily.
- **The dashboard's "ANOMALY DETECTED" during a simulation therefore doesn't indicate detection of the simulation.**
- The panels and tables display correctly what the gate writes; the problem is what reaches them, and when.

## 8. Simulator checks

| Check | Result | Evidence |
|---|---|---|
| Every profile generates traffic and completes | pass (17 profiles + FTP variant) | `tests/test_simulator.py`, both validation passes |
| Immediate stop | pass: stop returns in < 0.1 s, no open sockets | test + GUI probe |
| Repeated executions | pass: a new run after stop/completion works; a second concurrent start is refused | test + GUI probe |
| Resource cleanup | pass: 0 open sockets after every run | test |
| Logging | pass: JSON + flows CSV per run, auto-saved | test + GUI probe |
| Invalid targets | pass: public, link-local, multicast, broadcast, hostnames, IPv6 and non-allowlisted private addresses rejected | test + GUI probe |
| Configuration limits | pass: parameters clamped; duration limit stops a run ("limit-reached") | test |
| Stability | pass: two full validation passes (36 runs + warm-ups) without simulator errors | validation logs |
| Defect found and fixed | the lab DNS service stopped after any client that doesn't wait for replies (Windows UDP reset); regression test added | `tests/test_simulator.py` |

## 9. Recommendations

### A. Confirmed defects

| # | Defect | Where |
|---|---|---|
| A1 | Detections are lost silently: inference runs once per packet inside the capture callback, so packets queue without bound and are discarded at Off | `live_sniffer_ids.py` |
| A2 | Flows under 5 packets are never evaluated, and there's no flow finalisation, so the most common TON_IoT attack shapes can't be scored live | `live_sniffer_ids.py` |
| A3 | The calibration window can include the attack itself (cold start), and calibrates on whatever traffic happens to come first | `live_sniffer_ids.py` |
| A4 | ICMP flows share one key on a host: echo, replies and unreachables merge | `live_sniffer_ids.py` |
| A5 | (Simulator, fixed) The lab UDP service died after a Windows UDP reset | fixed; test added |
| A6 | (Project backup, fixed) The stage-2 snapshot zip had lost its folder structure | replaced by `_backup/CyberSentry_2026-11-19_snapshot-structured.zip` |

### B. Architectural limitations
- B1. Binary detection only: no attack-family output.
- B2. Training-data mismatch: ordinary traffic and attack-like traffic score in the same range on this PC; the model separates them only on TON_IoT-like data.
- B3. In-progress scoring with a per-flow vote favours long flows. In these tests the alerts went to normal downloads and sessions, never to short attacks.
- B4. The UI stores are bounded (100 rows / 40 decisions / 3 table rows). Totals survive, but the details of older events don't.

### C. Measurement limitations
- C1. Loopback only: one PC, so other programs' local traffic shares the interface and the processing budget. A two-PC lab on a cable or hotspot would remove most of it.
- C2. The "CyberSentry on captured packets" results use CyberSentry's own code, but outside real time. They show what it decides, not when.
- C3. The real-time figures in the 2-pass run were taken with two model instances sharing the CPU. The single-instance figures are §5 and §7.
- C4. The ICMP key collision (§4.2) and Windows SYN retries (§4.3) affect per-flow counts.
- C5. The frozen `.exe` was verified to start and close. Profile runs were verified from source (same code).

### D. Potential improvements (need your authorization; none implemented)

| # | Improvement | Expected impact | Risk / research implication |
|---|---|---|---|
| D2-a | Score each flow once when it finishes (FIN/RST or idle timeout) instead of per packet | Inference calls drop by roughly 10×. Lag could fall below real time. Short flows become scorable. Matches the training records (finished Zeek connections) | Changes what an "event" is. Alerts arrive at flow end. Needs re-validation. Alert volume on normal traffic would rise (B2) |
| D2-b | Move inference off the capture thread (bounded queue + worker, batched predictions) | Capture never blocks. Batching cuts per-event cost | Must report queue overflow explicitly rather than drop silently |
| D2-c | Replace the per-flow 4-of-5 vote with per-source aggregation (N anomalous flows in T s) | Scans and floods made of many short flows become alertable | New alert semantics; needs thresholds chosen on validation data |
| D2-d | Make calibration optional and explicit ("site baseline" on ≥ 500 known-normal flows), never on start-up traffic | Removes the cold-start and attack-in-warm-up masking | Without D3, alerts would then fire on most traffic (B2) |
| D3 | Retrain or extend the normal class with site traffic (validation set kept separate) | The only remedy for B2 | Methodology change; all reported numbers must be regenerated |
| A4-fix | Include ICMP id/type in the ICMP flow key | Separates pings and unreachables | Small extractor change; re-run the extraction tests |
| UI | Show "processing lag" and "packets pending" on the dashboard | Analysts can see when the view is stale | Display only |

Applying D2-a/b/c/d without D3 would make the live view current but would mostly surface false alarms. They're worth doing together, or with an explicit "TON_IoT-like networks only" scope.
