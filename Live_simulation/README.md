# CyberSentry Live Simulation

A standalone Windows desktop app that generates **controlled, bounded network traffic**. Each profile reproduces the flow shape of a TON_IoT category, so CyberSentry's live monitoring can be watched while it independently evaluates the traffic.

It doesn't import or change CyberSentry. It uses only the Python standard library.

| Document | Contents |
|---|---|
| `ATTACK_COVERAGE.md` | every TON_IoT category, what the model is, and which categories are simulated (coverage matrix) |
| `LIVE_DETECTION_VALIDATION.md` | what CyberSentry actually captured and decided, profile by profile |
| `KNOWN_LIMITATIONS.md` | what can't be simulated or detected live, and why |

## What it does and doesn't do
- **Does:** open TCP connections, send HTTP requests, DNS-format UDP queries, one-way UDP datagrams and ICMP echoes to a lab target, at bounded rates, and record each flow's ground truth.
- **Doesn't:**
  - exploit anything, run malware, steal or use real credentials, spoof addresses, persist, or touch files;
  - send anything to public addresses;
  - label traffic inside CyberSentry. Ground truth stays in the simulator's own logs.

## Launching

| How | Command / action |
|---|---|
| Packaged app | double-click **CyberSentry Live Simulation** on the desktop, or `dist\CyberSentrySim\CyberSentrySim.exe` |
| From source (no console) | `pythonw CyberSentrySim.pyw` in this folder (any Python 3.10+ with Tkinter) |
| Command line | `python ids_test_traffic_gen.py --list`, then `python ids_test_traffic_gen.py --target 127.0.0.1 --profile tcp_port_scan` |

The original pattern names still work on the command line: `--pattern port_scan | burst | bigxfer | baseline`. The untouched original script is in `original\`.

### Pin to the taskbar
- **Packaged app:** start it, right-click its icon on the taskbar, then **Pin to taskbar**. Or right-click the desktop shortcut → **Show more options → Pin to taskbar**.
- **Windows 11:** apps can't pin themselves; pinning is always a user action.

### Build the .exe yourself
```
powershell -ExecutionPolicy Bypass -File build\build_exe.ps1
```
- Creates a separate build environment (`build\.venv-build`, with PyInstaller only), builds `dist\CyberSentrySim\`, and creates the desktop shortcut.
- CyberSentry's `.venv` is not used or changed.
- Details: `build\BUILD.md`.

## Using it with CyberSentry (one PC)
1. **Start CyberSentry** (`run_cybersentry.ps1`). On the Dashboard, choose the interface **"Loopback Pseudo-Interface 1"**. Traffic to 127.0.0.1 never reaches the Wi-Fi adapter, so CyberSentry only sees it on Npcap's loopback adapter.
2. **Click On.** Let a little normal traffic run first. CyberSentry calibrates its live threshold on the first 30 scored events; see the limitations.
3. **In the simulator:**
   - choose "This PC (loopback)";
   - click **Start lab target services** (a web site, an FTP-style login service, a DNS-style responder, a UDP telemetry sink and a TCP session sink, all on 127.0.0.1);
   - pick a profile and press **Start**.
4. **Watch CyberSentry's Dashboard.** Compare with the simulator's ground truth in `logs\<run>_flows.csv`.

**Read the dashboard with care:**
- With the **original pipeline (v1)**, measured in `LIVE_DETECTION_VALIDATION.md`:
  - CyberSentry processed about 5 packets/s and fell minutes behind;
  - short connections could never alert.
- **Pipeline v2** (now the default) fixes both; see `../LIVE_REDESIGN_REPORT.md`.
- Other programs' loopback connections can still produce alerts.
- An alert on screen is not proof that the simulation was detected. Match it against the simulator's flows CSV (source 127.0.0.66 for mixed-demo events).

**Validation tools** (need CyberSentry's `.venv`; they don't modify CyberSentry):

| Script | Purpose |
|---|---|
| `validation\live_validation.py` | every profile through CyberSentry's pipeline |
| `validation\alert_trace.py` | per-event alert pipeline |
| `validation\latency_probe.py` | stage timing, backlog, drops |
| `validation\dashboard_check.py` | the real dashboard window (original pipeline) |
| `validation\app_v2_check.py` | either app with pipeline v2: alerts, DR-Score, actions, status row |
| `validation\acceptance_test.py` | live mixed-traffic acceptance test: CyberSentry and the simulator as separate processes, results compared after the run |

## Live detection demonstration (mixed traffic)

**Independence:**
- **The two programs only share network traffic.** The simulator never writes into CyberSentry, never sends labels or scores, and can't change its threshold or alerts.
- **Ground truth stays in the simulator's own run log** and is compared with CyberSentry's flow and alert logs only **after** the run (`validation/acceptance_test.py` does this automatically).

**Workflow:**
1. **Start CyberSentry.** Pipeline v2 is the default. For live detection on this laptop, select the experimental model `laptop_v3` in `System Code/config/live_settings.json` (`"model": "laptop_v3"`); the original model flags most normal traffic (see `../LIVE_REDESIGN_REPORT.md`).
2. **On the Dashboard,** choose **Loopback Pseudo-Interface 1** and click **On**.
3. **Start CyberSentry Live Simulation:** desktop shortcut, or `CyberSentrySim.pyw`.
4. **Select Mixed-Traffic Demonstration → Mixed normal + suspicious traffic,** and choose an intensity.
5. **Click Start lab target services** (or accept the prompt), then **Start**.
6. **Watch CyberSentry:**
   - the Live pipeline row (packets, flows, inference, latency, queues);
   - the trend chart (green = normal decisions);
   - "Real-time anomaly alert";
   - the alert table with DR-Score and suggested action (click a row for details).
7. **When the run finishes,** review the alerts. Suspicious events come from **127.0.0.66**, the simulated attacker; normal traffic comes from 127.0.0.1.
8. **Export:**
   - the simulator's ground-truth log: **Export selected run** (`logs\<run>.json`/`_flows.csv`);
   - CyberSentry's flow and alert logs: `System Code\data\live_logs\live_flows_*.csv`, `live_alerts_*.csv`;
   - CyberSentry's PDF/CSV reports from its Reports page.

**Intensity limits** (also shown in the app):

| Intensity | Duration | Background rate | Peak rate | Max parallel | Web request every | Download size | Suspicious events |
|---|---|---|---|---|---|---|---|
| Low | 180 s | 7 /s | 17 /s | 2 | 3 s | 256 KB | scan, refused flood, login failures, backdoor callbacks, injection |
| Medium | 240 s | 10 /s | 30 /s | 6 | 1.5 s | 1 MB | + HTTP flood |
| High | 300 s | 12 /s | 57 /s | 8 | 0.7 s | 5 MB | + DNS-style UDP flood |
| Custom | 30–600 s | Medium × 0.25–3 | refused if > 60 /s | ≤ 10 | – | – | Medium × 0.25–2 |

**Command line:**
```
python ids_test_traffic_gen.py --target 127.0.0.1 --mixed Medium --duration 240
```

**Network visibility (measured):**
- Traffic to 127.0.0.1, or to this PC's own address, never reaches the Wi-Fi adapter. It's only visible on Npcap's **Loopback Pseudo-Interface 1**, which both CyberSentry apps offer.
- On loopback, other programs' local connections are captured too. They're reported as "background" by the acceptance test, and can produce real (false) alerts.
- **For a cleaner demo use two machines** on an isolated link (below). CyberSentry then monitors the Wi-Fi/Ethernet interface the traffic actually crosses.

### Two PCs on a private lab network
- **On the target PC:** run this app, choose "Private lab network", enter that PC's own private IP, tick "I am authorized", and add it with **Allowlist...**. Then **Start lab target services**.
- **On the attacking PC:** enter the target IP, tick "I am authorized" (the IP must be on this PC's allowlist too), and run profiles.
- **CyberSentry:** run it on either PC, on the Wi-Fi/Ethernet interface.
- **Use a network you control:** a phone hotspot or a direct cable, never a shared or venue network.

## Profiles

| Category | Profile | Ground truth | TON_IoT type |
|---|---|---|---|
| Normal Traffic | Web browsing (periodic HTTP) | normal | normal |
| | DNS-style lookups (UDP) | normal | normal |
| | IoT telemetry (one-way UDP) | normal | normal |
| | Ordinary file downloads | normal | normal |
| | Long-lived session | normal | normal |
| | ICMP echo (ping) | normal | normal |
| Reconnaissance | TCP port scan | attack-like | scanning |
| | UDP port probe | attack-like | scanning |
| Connection-Based Attacks | Refused-connection flood (DoS-like) | attack-like | dos |
| | Backdoor-style callback attempts | attack-like | backdoor |
| | Repeated login failures (password-guessing pattern) | attack-like | password |
| Traffic-Volume Attacks | HTTP request flood | attack-like | ddos |
| | Multi-source flood (lab DDoS, loopback only) | attack-like | ddos |
| | DNS-style UDP flood | attack-like | ddos / dos |
| Data-Transfer Patterns | Large outbound transfer | attack-like | none (volume test) |
| Web-Application Attack Patterns | Injection-pattern web requests | attack-like | injection |
| | XSS-pattern web requests | attack-like | xss |

**Not implemented:** ransomware and MITM (see `ATTACK_COVERAGE.md`).

## Safety
- **Targets:**
  - loopback (127.0.0.0/8) always;
  - private addresses (10/8, 172.16/12, 192.168/16) only when on `config\allowlist.json` **and** "I am authorized" is ticked;
  - everything else rejected, with no override;
  - IPv4 literals only, so nothing is resolved.
- **Hard caps per run** (`cybersentry_sim\safety.py`):

  | Limit | Value |
  |---|---|
  | Duration | 120 s |
  | Connections | 600 |
  | Requests | 600 |
  | UDP datagrams | 2,000 |
  | Rate | 60 actions/s |
  | Workers | 10 |
  | Ports per scan | 1,024 |
  | Per transfer | 50 MB |
  | Total transfer | 200 MB |
  | ICMP echoes | 20 |

  Out-of-range values are clamped.
- **Execution:**
  - one run at a time (Start is disabled while running);
  - **Stop** closes every socket immediately;
  - closing the window stops the run and the lab services.
- **Lab services** bind to the chosen address only, store nothing and accept no logins.

## Logs
- Every finished run is written to `logs\`:
  - `<run_id>.json`: parameters, limits, timings, counters, log lines, ground-truth flows;
  - `<run_id>_flows.csv`: one row per connection or datagram flow, with src/dst, ports, outcome, label and TON type.
- **Export selected run / Export all runs** copy them anywhere.

## Folder layout
```
Live_simulation\
  CyberSentrySim.pyw            app entry point (no console)
  ids_test_traffic_gen.py       refined command-line generator (same engine)
  cybersentry_sim\              safety, lab_server, engine, profiles, gui, paths
  config\allowlist.json         private lab targets you're authorized to test
  assets\                       icon (.ico/.png)
  build\                        PyInstaller spec, build script, icon generator, shortcut script, BUILD.md
  analysis\                     dataset audit script and results (needs CyberSentry's venv and the CSV)
  validation\                   live validation harness and results (needs CyberSentry's venv)
  tests\                        unit tests for the simulator (standard library unittest)
  original\                     the original ids_test_traffic_gen.py, unchanged
  logs\                         run logs (created at run time)
```
