<p align="center"><img src="banner.svg" alt="CyberSentry" width="100%"></p>

<p align="center"><img src="https://img.shields.io/badge/Python-3.13-164979?style=flat-square&logo=python&logoColor=00FFC8&labelColor=0a192f" alt="Python 3.13"> <img src="https://img.shields.io/badge/TensorFlow-Keras-164979?style=flat-square&logo=tensorflow&logoColor=00FFC8&labelColor=0a192f" alt="TensorFlow Keras"> <img src="https://img.shields.io/badge/Platform-Windows_10_%2F_11-164979?style=flat-square&logo=windows&logoColor=00FFC8&labelColor=0a192f" alt="Platform Windows 10 / 11"> <img src="https://img.shields.io/badge/ROC_AUC-0.979-164979?style=flat-square&logoColor=00FFC8&labelColor=0a192f" alt="ROC AUC 0.979"> <img src="https://img.shields.io/badge/Thesis-BS_Computer_Science-164979?style=flat-square&logoColor=00FFC8&labelColor=0a192f" alt="Thesis BS Computer Science"></p>

An anomaly-based network intrusion detection system for a single Windows computer. It captures traffic on a chosen network interface, groups the packets into connections, and uses a MAD-GAN model trained on the TON_IoT dataset to flag connections that do not look like normal traffic.

Undergraduate thesis of **Mikko Erron C. Briones**, **David Nicholson J. Bungubung**, **Althea Louise B. Ocomen** and **Donn Ronniel G. Salapong**, submitted in November 2026 for the degree of Bachelor of Science in Computer Science at San Beda University. **Thesis adviser:** Asst. Prof. Jennifer T. Carpio, DIT

**Full manuscript:** [`Manuscript/CYBERSENTRY_MANUSCRIPT.pdf`](Manuscript/CYBERSENTRY_MANUSCRIPT.pdf)

![Dashboard](screenshots/dashboard.png)

## Features

- Live capture on a selected interface (Wi-Fi, Ethernet or Loopback), started with **On** and stopped with **Pause** or **Off**
- Each finished connection described by 18 flow features (ports, protocol, duration, bytes, packet counts, connection state)
- MAD-GAN scoring: the generator reconstructs each flow, and an Isolation Forest trained on normal traffic scores the reconstruction error against a trained threshold
- DR-Score (0 to 1) shown for every decision
- Related anomalous connections grouped into one alert instead of one alert per flow
- Urgency levels (Critical, High, Medium, Low) and a suspected category with its evidence strength, both explanations that never change a detection decision
- Alert Center with every kept alert, most urgent first, and a plain-language explanation of each
- Source MAC address shown only when the device can be identified reliably on the local network
- Alarm sounds, a screen-edge flash and a spoken warning for High and Critical alerts, configurable under **Notification settings**
- Dashboard, Visualization and Reports pages, with PDF and CSV export and a section picker
- Offline evaluation and a labelled TON_IoT replay, kept separate from live results
- Local Administrator and Standard User accounts, with salted PBKDF2-SHA256 password hashes, account creation, recovery codes and login lockout
- Optional Detection Environment (`Live_simulation/`) that sends bounded test traffic to this PC only (127.0.0.1)

**Urgency levels:** <img src="https://img.shields.io/badge/Critical-FF4D4D?style=flat-square&labelColor=0a192f" alt="Critical"> <img src="https://img.shields.io/badge/High-FF9D00?style=flat-square&labelColor=0a192f" alt="High"> <img src="https://img.shields.io/badge/Medium-FFD21F?style=flat-square&labelColor=0a192f" alt="Medium"> <img src="https://img.shields.io/badge/Low-43C2FF?style=flat-square&labelColor=0a192f" alt="Low">

## Results

Offline evaluation on the labelled TON_IoT test split (154,939 records: 10,000 normal, 144,939 attack):

<img src="results.svg" alt="Accuracy 96.18%, precision 99.61%, recall 96.30%, F1-score 97.93%, ROC AUC 0.979, false positive rate 5.45%" width="100%">

- Confusion matrix: TN 9,455, FP 545, FN 5,366, TP 139,573 (`System Code/data/evaluation/ton_iot_evaluation.json`)
- The labelled replay (460 records) gives TN 135, FP 5, FN 19, TP 301.
- Live traffic has no labels, so live decision counts are not an accuracy measurement.

## Built with

Python 3.13, TensorFlow/Keras, scikit-learn, pandas, Scapy, Npcap, Tkinter, ReportLab

## Run it

Requires Windows 10 or 11, Python 3.13 and [Npcap](https://npcap.com/) (installed in WinPcap API-compatible mode) for live capture.

1. Install the packages:
   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. Create the first Administrator account: `.\run_cybersentry.ps1 set-password`
3. Start the app: `.\run_cybersentry.ps1`
4. Sign in, choose an interface in the header and click **On**.

Other commands:

```powershell
.\run_cybersentry.ps1 dashboard                                    # modular dashboard app
.\run_cybersentry.ps1 evaluate "data\train_test_network(in).csv"   # offline evaluation
.\run_cybersentry.ps1 replay-check                                 # labelled replay, headless
.\run_cybersentry.ps1 demo                                         # labelled replay window
.\run_cybersentry.ps1 tests                                        # regression tests
```

## Project structure

```
CyberSentry/
├── README.md
├── requirements.txt
├── run_cybersentry.ps1 / .bat   # launcher
├── System Code/
│   ├── backend/      # capture, flows, inference, alerts, urgency, accounts, reports
│   ├── frontend/     # desktop app (CyberSentry_single.py) and UI modules
│   ├── model/        # trained MAD-GAN, scalers, Isolation Forest and threshold
│   ├── config/       # UI and live-engine settings
│   ├── data/         # verified evaluation summary and replay scenario
│   ├── experiments/  # analysis scripts
│   └── tests/        # regression tests
├── Live_simulation/  # optional local test-traffic generator
├── Model Code/       # training notebooks (MAD-GAN and baseline)
├── data/             # TON_IoT Train_Test_Network dataset
├── Manuscript/       # thesis manuscript (DOCX and PDF)
└── screenshots/
```

## Screenshots

| Alert Center | Reports |
|---|---|
| ![Alert Center](screenshots/alert-center.png) | ![Reports](screenshots/reports.png) |

| Visualization | Login |
|---|---|
| ![Visualization](screenshots/visualization.png) | ![Login](screenshots/login.png) |

## Data

The model was trained and evaluated on the *Train_Test_Network* file of the [TON_IoT dataset](https://research.unsw.edu.au/projects/toniot-datasets) by the Intelligent Security Group, UNSW Canberra Cyber. It is included as `data/train_test_network(in).csv` (SHA-256 `5d1cd899...c554c8`, the file the evaluation was run on).

## Limitations

- Monitors only the selected interface of the computer it runs on, not the whole network
- Detects and explains, but does not block traffic
- Suspected categories describe the observed behaviour and are not confirmed attacks
- The model learned "normal" from the TON_IoT network, so ordinary traffic from another network can look unusual to it
- MAC addresses are unavailable for internet and Loopback sources

## References

- Moustafa, N. et al., TON_IoT datasets, UNSW Canberra Cyber
- Li, D. et al., *MAD-GAN: Multivariate Anomaly Detection for Time Series Data with Generative Adversarial Networks* (2019)
