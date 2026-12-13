"""
help_texts.py - wording for the "(?)" tooltips in dashboard.py and CyberSentry_single.py.

Every text describes what the system actually does (pipeline v2, original MAD-GAN, trained
threshold, Isolation Forest decision; severity levels come from the anomaly score of flagged events;
the DR-Score is displayed as its own number).
help_for(title) matches a panel/chart title by its beginning, so longer titles such as
"Anomaly trend chart (DR-Score per decision; ...)" still find their text.
"""

HELP = {
    # ----------------------------------------------------------------- Dashboard
    "selected interface": (
        "The network adapter CyberSentry captures packets from (for example Wi-Fi, Ethernet or "
        "Loopback). Only traffic that passes through this interface is analysed. Click Off before "
        "choosing another interface."),
    "monitoring status": (
        "Whether live capture is running. OFFLINE/OFF: nothing is captured. ONLINE/ACTIVE: packets on "
        "the selected interface are being captured and analysed. PAUSED: capture is suspended."),
    "control actions": (
        "On starts capturing and analysing traffic on the selected interface. Pause suspends it. Off "
        "stops it; connections still open are finished and scored first, so nothing is discarded."),
    "real-time anomaly alert": (
        "The most recent confirmed alert. An alert is raised when the model marks several related "
        "connections as anomalous (at least 3 connections with the same pattern within 60 s, or a "
        "transfer of 1 MB or more). It shows its source, destination, time and DR-Score."),
    "active anomaly alert": (
        "How many confirmed alerts this session has, and how many individual connections the model "
        "has scored as anomalous. Related anomalous connections are grouped into one alert."),
    "recent confirmed anomalies": (
        "One row per confirmed alert, most urgent first. Urgency / DR-Score = the alert's urgency (which already "
        "includes its severity) with its highest DR-Score below it. Anomaly Description = the pattern seen "
        "and its evidence. IP Address = the alert's source IP. "
        "Anomaly Type = the SUSPECTED category (\"Possible ...\") with its "
        "evidence strength, assigned after detection from the alert's observed evidence (\"Unclassified "
        "Anomaly\" when the evidence is insufficient). It is not a confirmed attack: the model flags deviation "
        "from learned normal traffic, not an attack type. MAC Address = the source device's MAC, shown "
        "only when captured frames or this PC's ARP table identify it unambiguously on the local network, "
        "otherwise \"Unavailable\" (internet sources arrive with the router's MAC; Loopback has no MAC). "
        "Suggested Action = what to check. The severity (how far the highest anomaly score is above the "
        "trained threshold) and the full cause are in the Alert Center and the reports. A row updates as its "
        "incident grows; it is not duplicated."),
    "confirmed alerts": (
        "One row per confirmed alert: time, suspected category, pattern, severity (from the anomaly "
        "score) with the DR-Score, and a suggested action. "
        "Click a row for its evidence and the model's values."),
    "dr-score": (
        "Discrimination and Reconstruction score (0 to 1): combines how badly the MAD-GAN generator "
        "could reconstruct the connection with the discriminator's opinion. It is displayed for every "
        "scored connection. The anomaly decision comes from the Isolation Forest score of the "
        "reconstruction error compared with the trained threshold, and the severity level (Low to "
        "Critical) of a flagged event comes from that same anomaly score, not from the DR-Score."),
    "timestamp": "Time of the most recent model decision (when the connection was scored).",
    "live detection results": (
        "The model's decision for the most recently scored connection: NORMAL or ANOMALY. NO DATA "
        "means nothing has been scored yet."),
    "flagged network traffic": (
        "Individual connections (flows) the model scored as anomalous, newest first, with their "
        "time and DR-Score. One flagged connection is not yet an alert."),
    "traffic activity visualization": (
        "How many connections the model scored and how many of them were anomalous. See the legend "
        "under the chart for the meaning of each bar and colour."),
    "anomaly trend chart": (
        "DR-Score of the most recent model decisions, oldest on the left. Each dot is one scored "
        "connection, coloured by the model's decision."),
    "dr-score trend chart": (
        "DR-Score of the most recent model decisions, oldest on the left. Each point is one scored "
        "connection, coloured by the model's decision."),
    "session summary": (
        "Live totals for this monitoring session: packets captured on the selected interface, "
        "connections (flows) the model scored, and how many it judged normal or anomalous. Live "
        "traffic has no labels, so these are counts, not accuracy (that is on the Reports page)."),
    "per-type detection": (
        "Offline evaluation on the labelled TON_IoT test split: for each traffic type, how many "
        "records there were and what share the model flagged as anomalous. For attack types this "
        "is the detection rate; for 'normal' it is the false positive rate."),
    "protocol distribution (live)": (
        "Connections the model scored in this session, grouped by network protocol (TCP, UDP, "
        "ICMP, other), whether judged normal or anomalous."),
    "live pipeline": (
        "Health of the detector itself: packets captured, processed and dropped, connections "
        "(flows) scored, inference time per flow, and the delay between a connection ending and its "
        "decision (up to about 11 s, because idle connections are closed after 10 s)."),
    # ----------------------------------------------------------------- Reports
    "confusion matrix": (
        "Offline evaluation of the original MAD-GAN on the held-out TON_IoT test split (records not "
        "used in training). Rows are the true labels, columns the model's predictions: TN = normal "
        "correctly passed, FP = normal wrongly flagged, FN = attack missed, TP = attack detected."),
    "evaluation metrics": (
        "Accuracy: share of all records classified correctly. Precision: share of flagged records "
        "that were attacks. Recall: share of attacks detected. F1: balance of precision and recall. "
        "ROC-AUC: separation of normal and attack across all thresholds. FPR/FNR: normal records "
        "wrongly flagged / attacks missed. The test split is mostly attacks, so FPR, FNR and ROC-AUC "
        "are the fairest figures."),
    "accuracy": "Share of all test records the model classified correctly (normal and attack).",
    "precision": "Of the records the model flagged as anomalous, the share that really were attacks.",
    "recall": "Of all attack records, the share the model detected (detection rate).",
    "f1-score": "Balance (harmonic mean) of precision and recall.",
    "roc-auc": (
        "How well the anomaly score separates normal from attack records over all possible thresholds "
        "(1.0 = perfect, 0.5 = no better than chance)."),
    "fpr/fnr": (
        "False Positive Rate: share of normal records wrongly flagged. False Negative Rate: share of "
        "attack records missed. Both are lower-is-better."),
    "live session": (
        "Counts from the current live session. Live traffic has no labels, so these are counts of "
        "the model's decisions, not an accuracy measurement."),
    "reports": (
        "Generate and export PDF or CSV reports: live decision counts, the verified offline "
        "evaluation and any TON_IoT replay results, kept in separate sections."),
    "ton_iot replay": (
        "Replays labelled TON_IoT test records through the same model. The true label is kept "
        "separately and compared only after the model decides, so you can check detections."),
    # ----------------------------------------------------------------- Visualization
    "dr-score graph": (
        "DR-Score of the last model decisions (one point per scored connection), oldest on the left. "
        "Colours show the model's decision."),
    "live dr-score stream": (
        "DR-Score of the last model decisions (one point per scored connection), oldest on the left. "
        "Colours show the model's decision."),
    "timeline chart": "Number of model decisions per minute, split into normal and anomalous.",
    "live traffic timeline": (
        "Scored connections per screen update (the last 10 updates that had new decisions), with the "
        "anomalous part in red."),
    "anomaly severity": (
        "Severity of the flagged (anomalous) decisions: how far each one's anomaly score is above the "
        "trained threshold, grouped as Low, Medium, High or Critical (cut-offs from the TON_IoT "
        "validation split). Normal decisions have no severity. It never changes a decision."),
    "live anomaly severity distribution": (
        "Share of the recent flagged decisions at each severity level (Low, Medium, High, Critical): "
        "how far the anomaly score is above the trained threshold. Normal decisions have no severity."),
    "live dr-score severity distribution": (
        "Share of the recent flagged decisions at each severity level (Low, Medium, High, Critical): "
        "how far the anomaly score is above the trained threshold. Normal decisions have no severity."),
    "traffic instance visualization": (
        "Totals for this session: normal and anomalous decisions (and simulated or replay records "
        "if any), counted separately."),
    "protocol distribution": "Scored connections in this session, by network protocol.",
    "live protocol distribution": (
        "Scored connections in this session by network protocol (TCP, UDP, ICMP, other), whether the "
        "model judged them normal or anomalous."),
    "severity legend": (
        "Explains the severity levels of flagged events (how far the anomaly score is above the trained "
        "threshold) used in the charts, tables and reports."),
    # ----------------------------------------------------------------- Detection Environment
    "detection environment": (
        "Choose how test traffic is provided. Detection works the same in both modes: same model, "
        "same threshold, alerts never filtered."),
    "normal monitoring": "Default mode: only real traffic on the selected interface is analysed; nothing is generated.",
    "heavy network environment": (
        "Optional and off by default. Runs the Live Simulation's mixed scenario as a separate program, "
        "sending bounded test traffic to this PC (127.0.0.1) only. CyberSentry sees it only when "
        "capturing on Loopback. The simulator never sends labels or alerts to CyberSentry."),
    # ----------------------------------------------------------------- About / model
    "model information": (
        "The original MAD-GAN trained on TON_IoT (18 flow features). Experimental retrained models "
        "exist separately and are used only if selected in the settings file."),
    # ----------------------------------------------------------------- Panel recommendations (2026-12-10)
    "alert urgency summary": (
        "Confirmed alerts by urgency (Critical, High, Medium, Low). Click a count to open the Alert Center "
        "filtered to that level. Urgency ranks alerts for attention from evidence already recorded: "
        "severity (how far the highest anomaly score is above the trained threshold), how many anomalous "
        "connections the incident grouped, and the suspected behaviour when its evidence is at least "
        "moderate. It is a triage aid, not a confirmed-harm rating, and it never changes a detection."),
    "this device": (
        "The computer running CyberSentry and the interface it captures from: device (host) name, "
        "interface, local IPv4 address, this adapter's own MAC address and its connection state. It does "
        "not identify other devices on the network; their MAC addresses are usually not visible on a "
        "switched or routed network."),
    "accounts": (
        "Local CyberSentry accounts. Administrators create accounts, reset passwords, change roles, and "
        "enable, disable or delete accounts. Standard Users can monitor, view alerts, generate reports "
        "and change their own password. Passwords are stored only as salted hashes."),
    "alert center": (
        "Every confirmed alert kept in this session (newest 200), most urgent first, with filters by "
        "urgency and a full explanation of why each alert was raised. DNS names are looked up only on "
        "request and are not a verified device identity."),
}


def help_for(title):
    """Tooltip text for a title, or None. Matches the longest key the title starts with."""
    t = str(title or "").strip().lower()
    best = None
    for key in HELP:
        if t.startswith(key) and (best is None or len(key) > len(best)):
            best = key
    return HELP[best] if best else None
