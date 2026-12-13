"""
about_page.py - content of the "About" tab (shared drawing code; dashboard.py and
CyberSentry_single.py each have their own page class with header and sidebar).

The text describes the implementation as it is in this project (backend/inference_pipeline.py,
live_engine.py, flow_tracker.py, alert_aggregator.py, System Code/model/config.json):
dense generator/discriminator on single flow records, decision = Isolation Forest score of the
reconstruction error vs the trained threshold, severity of flagged events from that anomaly score,
DR-Score displayed as its own number.
"""
import tkinter as tk

ABOUT_DESIGN_HEIGHT = 2400   # taller page; it scrolls (content about 2050 px + 2026-12-10 feature lines)

SECTIONS = [
    ("About CyberSentry", None, [
        ("p", "CyberSentry is a network intrusion detection system: a desktop program that watches the network "
              "traffic of this computer and warns you when some of that traffic looks unusual, which can be a "
              "sign of an attack such as a port scan, a flood of connections or a password-guessing attempt."),
        ("p", "It is an anomaly-based system. Instead of matching traffic against a list of known attacks, it "
              "uses a machine-learning model that has learned what normal network connections look like, and "
              "flags connections that do not fit that picture."),
        ("h", "How it works, in short"),
        ("b", "You choose a network interface (for example Wi-Fi, Ethernet or Loopback) and click On."),
        ("b", "CyberSentry captures the packets on that interface and groups them into connections."),
        ("b", "Each finished connection is described by 18 measurements (ports, protocol, duration, bytes, "
              "packets and rates) and checked by the trained model."),
        ("b", "When several related connections are judged anomalous, CyberSentry raises an alert with the "
              "evidence, a DR-Score and a suggested action."),
        ("h", "What you can do with it"),
        ("b", "Monitor live traffic and see each decision, alert and DR-Score on the Dashboard, with confirmed "
              "alerts counted and ranked by urgency (Critical, High, Medium, Low) and the full list in the "
              "Alert Center. Urgency is a triage aid from recorded evidence; it never changes a detection."),
        ("b", "See which computer and interface are being monitored: device name, interface, local IP address "
              "and this adapter's own MAC address. Other devices on the network are not identified."),
        ("b", "Follow the results over time on the Visualization page."),
        ("b", "Review the model's verified evaluation results and export PDF or CSV reports on the Reports page, "
              "choosing which sections each report includes."),
        ("b", "Sign in with a local account, or create one with Create New Account (always a Standard User). "
              "Administrators manage accounts and roles on the Accounts page and can issue a one-time recovery "
              "code for Forgot Password."),
        ("b", "Critical and High alerts are announced with an emergency sound, a short screen-edge flash and a "
              "spoken warning (Notification settings in the sidebar). The source device's MAC address is shown "
              "only when it is reliably identifiable on the local network, otherwise \"Unavailable\"."),
        ("b", "Run the TON_IoT replay: labelled test records go through the same model, and each decision is "
              "compared with the record's true label, so you can check how detection performs."),
        ("b", "Optionally generate controlled test traffic in the Detection Environment tab."),
        ("n", "Everything runs locally on this computer: no internet connection, cloud service or external API "
              "is needed. CyberSentry detects and suggests actions; it does not block traffic itself."),
    ]),
    ("What is MAD-GAN?", None, [
        ("p", "MAD-GAN stands for Multivariate Anomaly Detection with Generative Adversarial Networks "
              "(Li et al., 2019). It is a way of using a GAN to find unusual behaviour in data that has many "
              "measurements at once."),
        ("h", "Generative Adversarial Networks (GANs)"),
        ("p", "A GAN is made of two neural networks that are trained against each other:"),
        ("b", "The generator learns to produce data that looks like the real training data."),
        ("b", "The discriminator learns to tell real data apart from the generator's output."),
        ("p", "As training goes on, each network pushes the other to improve: the generator becomes better at "
              "imitating the training data, and the discriminator becomes better at spotting what does not "
              "look real."),
        ("h", "Learning what normal traffic looks like"),
        ("p", "For anomaly detection, the model is trained only on normal network traffic. It therefore learns "
              "the patterns of normal connections, and nothing about specific attacks."),
        ("h", "Why this helps find anomalies"),
        ("p", "When the trained model is shown a new connection, it tries to reproduce it. A normal connection "
              "is reproduced closely. An unusual one, such as a scan probing many ports, is reproduced poorly, "
              "and that difference (the reconstruction error) is a signal that the connection is anomalous. "
              "Because the model never needed examples of attacks, it can in principle notice unfamiliar "
              "behaviour too, although it is not guaranteed to detect every new attack."),
    ]),
    ("How MAD-GAN is used in CyberSentry", None, [
        ("h", "The detection pipeline"),
        ("o", "1. Capture: packets are captured from the interface you selected, only after you click On."),
        ("o", "2. Connections (flows): packets are grouped into connections. A connection is finished when it "
              "closes (FIN or RST) or after 10 seconds without packets; very long connections are scored in "
              "segments."),
        ("o", "3. Features: each finished connection becomes one record of 18 flow features, the same ones the "
              "model was trained with on the TON_IoT dataset, scaled exactly as in training."),
        ("o", "4. Reconstruction: the MAD-GAN generator reconstructs the record, and the reconstruction error "
              "is measured."),
        ("o", "5. Decision: an Isolation Forest, trained on the reconstruction errors of normal traffic, turns "
              "that error into an anomaly score. If the score is above the threshold fixed during training, the "
              "connection is marked ANOMALY; otherwise NORMAL."),
        ("o", "6. DR-Score: CyberSentry also computes the Discrimination and Reconstruction score (0 to 1), "
              "combining the reconstruction error with the discriminator's opinion of the record. It is "
              "displayed next to each decision; it does not make the decision."),
        ("o", "6b. Severity: each flagged connection or alert gets a severity level (Low, Medium, High or "
              "Critical) from how far its anomaly score is above the threshold, the same score that made the "
              "decision. Normal connections have no severity."),
        ("o", "7. Alerts: anomalous connections with the same pattern are grouped into one incident. An alert "
              "is confirmed when at least 3 such connections occur within 60 seconds (or a transfer reaches "
              "1 MB), and it is updated as the incident grows instead of being repeated."),
        ("o", "8. Display: decisions, alerts, DR-Scores and charts appear on the Dashboard and Visualization "
              "pages, and every decision and alert is written to log files."),
        ("h", "This implementation"),
        ("b", "The generator and discriminator in this model are dense (fully connected) neural networks that "
              "score one connection record at a time. The original MAD-GAN paper uses LSTM networks over time "
              "sequences; this system does not."),
        ("b", "The detection decision comes from the Isolation Forest on the reconstruction error and the "
              "trained threshold. The same model and threshold are used in every mode, including the TON_IoT "
              "replay and the Detection Environment."),
        ("h", "Model information"),
        ("b", "Model in use by default: the original MAD-GAN trained on the TON_IoT network dataset "
              "(System Code/model). Its offline evaluation is shown on the Reports page."),
        ("b", "Experimental models retrained with additional local traffic exist in a separate folder "
              "(System Code/model_experimental). They are not used unless explicitly selected in the "
              "settings file, and they are not the research model."),
        ("h", "Good to know"),
        ("b", "The model learned 'normal' from the TON_IoT test network. Ordinary traffic from a different "
              "network, such as a home laptop, can look unfamiliar to it and is often flagged; live alerts "
              "should be reviewed by a person."),
        ("b", "Live traffic has no labels, so live counts are not an accuracy measurement. The TON_IoT replay "
              "and the offline evaluation are the ways to check accuracy."),
    ]),
]


def bind_mousewheel(widget, canvas):
    """Kept for compatibility; wheel scrolling is now handled for every page by
    responsive_layout.install_wheel_scrolling (binding it here too would scroll twice)."""
    return None


def build_about_panel(parent, colors, fonts, wrap=1000):
    """Draw the About cards into a new frame and return it. colors: BG, PANEL, TEXT, MUTED, ACCENT."""
    c, f = colors, fonts
    root = tk.Frame(parent, bg=c["BG"])
    for title, _unused, items in SECTIONS:
        card = tk.Frame(root, bg=c["PANEL"], padx=22, pady=14)
        card.pack(fill="x", pady=(0, 16))
        tk.Frame(card, bg=c["ACCENT"], height=3).pack(fill="x", pady=(0, 10))
        tk.Label(card, text=title, bg=c["PANEL"], fg=c["TEXT"], font=f["title"], anchor="w").pack(fill="x")
        for kind, text in items:
            if kind == "h":
                tk.Label(card, text=text, bg=c["PANEL"], fg=c["ACCENT"], font=f["heading"], anchor="w",
                         justify="left").pack(fill="x", pady=(10, 2))
            elif kind == "b":
                row = tk.Frame(card, bg=c["PANEL"])
                row.pack(fill="x", pady=1)
                tk.Label(row, text="•", bg=c["PANEL"], fg=c["ACCENT"], font=f["text"]).pack(side="left", anchor="n")
                tk.Label(row, text=text, bg=c["PANEL"], fg=c["TEXT"], font=f["text"], anchor="w", justify="left",
                         wraplength=wrap - 30).pack(side="left", fill="x", padx=(6, 0))
            elif kind == "o":
                tk.Label(card, text=text, bg=c["PANEL"], fg=c["TEXT"], font=f["text"], anchor="w",
                         justify="left", wraplength=wrap).pack(fill="x", pady=2)
            elif kind == "n":
                tk.Label(card, text=text, bg=c["PANEL"], fg=c["MUTED"], font=f["small"], anchor="w",
                         justify="left", wraplength=wrap).pack(fill="x", pady=(10, 0))
            else:
                tk.Label(card, text=text, bg=c["PANEL"], fg=c["TEXT"], font=f["text"], anchor="w",
                         justify="left", wraplength=wrap).pack(fill="x", pady=(2, 4))
    return root
