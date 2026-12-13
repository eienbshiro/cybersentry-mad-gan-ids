# Known Limitations

This report separates **offline model evaluation** (labelled TON_IoT records, `CYBERSENTRY_DETECTION_VALIDATION.md` in the project root) from **live network detection** (traffic captured from an interface).

## 1. What CyberSentry can and can't claim
- **Binary anomaly detection only.** CyberSentry decides "normal" or "anomalous". It never identifies which attack family it saw, and the simulator's category names are not CyberSentry outputs.
- **Flow statistics only.** The model never sees payloads.
  - An "injection", "XSS" or "password" flow is judged purely by its size and timing.
  - The same flow shape with harmless content gets the same score. The simulator's inert markers are therefore enough, and real attack strings would add nothing.

## 2. Categories evaluated offline but not reproducible live

| Category | Offline (test split) | Live |
|---|---|---|
| ransomware | 99.46% flagged | Not simulated: single mid-session SMB packets can't be produced with ordinary sockets; real SMB traffic would involve the Windows file-sharing service |
| mitm | 71.76% flagged | Not simulated: needs ARP/DNS spoofing of other hosts; unsafe and needs extra infrastructure |
| ddos (truly distributed) | 82.64% flagged | Only a single-PC approximation: loopback sources 127.0.0.2–9 |

## 3. Live pipeline limitations (measured; details in `LIVE_DETECTION_VALIDATION.md`)
1. **Same-PC traffic is only visible on the loopback adapter.** Traffic to 127.0.0.1, or to this PC's own Wi-Fi address, never crosses the Wi-Fi adapter. CyberSentry must monitor "Loopback Pseudo-Interface 1"; both apps already offer it.
2. **Throughput.**
   - CyberSentry runs the full model on every packet of every flow with 5 or more packets, one packet at a time. That is a few packets per second on this laptop.
   - Background loopback traffic from other programs already arrives faster, so the live view falls further and further behind.
   - Large or fast simulations make this worse. The simulator's presentation defaults are deliberately small.
3. **Short connections can't alert.**
   - The live gate scores a flow only from its 5th packet, and needs 4 anomalous votes in its last 5 scores. So a connection needs at least 8 packets to ever alert.
   - Scans, refused-connection floods, backdoor callbacks and most DDoS/XSS records are 1–6 packets (in TON_IoT and in the simulation alike).
4. **The 30-event calibration hides alerts.**
   - The live threshold becomes the 95th percentile of the first 30 scores + 0.01.
   - On loopback "normal" traffic the model already scores everything high, so the live threshold ends up far above the trained threshold, and almost nothing passes it afterwards.
   - If attack traffic is present during calibration, it raises the threshold further.
5. **Training-data mismatch.** Even ordinary simulated "normal" traffic (HTTP, downloads, sessions) is scored as anomalous by the model. TON_IoT's normal class is mostly tiny one-way UDP, so live flows don't resemble it (`CYBERSENTRY_DETECTION_VALIDATION.md` §7).
6. **Flows are scored while in progress,** not when finished. The features of a half-finished connection differ from the finished Zeek records the model was trained on.
7. **Dashboard alerts during a loopback test may not be the simulation's.**
   - Other programs keep long-lived loopback connections. They score above the threshold and pass the vote easily.
   - In the real-dashboard check, all 2,114 displayed anomaly decisions came from them, and the simulation's flows were never displayed within 4 minutes.
8. **Pending work is discarded at Off.** Packets still waiting in the capture buffer when monitoring stops are never processed: 1,232 and 1,356 in two measurements.
9. **Bounded displays.**
   - `data_store.logs` keeps 100 rows (1,080 of 1,180 were overwritten in one test), the alert panel the last 40 decisions, and the anomaly table 3 rows.
   - Totals are kept; details aren't.
10. **ICMP key collision.** All ICMP between the same two addresses is one CyberSentry flow, including echo, replies and the ICMP unreachables caused by UDP probes. Per-run ICMP results can include earlier packets.

**Bottom line:** in the measured runs, **no attack-like simulation produced a dashboard alert from its own traffic** (except the large upload, which isn't a dataset category), while 3 of 6 normal profiles did. The model's scores were above the trained threshold for everything it scored. Inference works; live detection doesn't. See `LIVE_DETECTION_VALIDATION.md`.

## 4. Simulator limitations
- **Flow shapes only approximate TON_IoT.**
  - On loopback, Windows answers a closed TCP port with RST and retries the SYN up to twice, so a refused attempt is 4–6 packets, not the dataset's 2.
  - The exact count depends on timing (49 vs 42 refused-flood flows reached 5 packets in two passes). That's packet-count variation, not model inconsistency.
  - A lab target on a real network behaves differently.
- **Single host.** Source diversity is limited to loopback addresses. Real distributed attacks and real IoT devices aren't reproduced.
- **ICMP** uses the system `ping` tool, so only echo requests are possible.
- **Rates and volumes are capped** on purpose (see README). The simulator can't reproduce high-volume floods, and isn't meant to.
- **Ground truth** is the profile's intended class, kept in the simulator's logs. It isn't a label CyberSentry ever sees.

## 5. Not changed (by instruction)
The MAD-GAN model, weights, scalers, the trained threshold, the live gate and both CyberSentry apps were not modified. The limitations in §3 are documented, not fixed. The live-gate redesign remains decision D2 in `CYBERSENTRY_FINAL_STATUS.md`.
