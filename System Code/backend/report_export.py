"""
report_export.py
----------------
Genuine PDF / CSV report export shared by the Reports pages
(frontend/dashboard.py, frontend/reports.py).

A report has two clearly separated parts:

  1. LIVE SESSION: the records in data_manager.data_store, i.e. what the
     live IDS decided in this session. These have NO ground truth, so the
     section only counts decisions; it never shows accuracy, precision, a
     confusion matrix, etc. Records from the opt-in random test feed are
     labelled SIMULATED, and TON_IoT replay records REPLAY; both are counted
     separately from live decisions.

  2. OFFLINE EVALUATION: the labelled TON_IoT test-split results from
     data/evaluation/ton_iot_evaluation.json, only if that file is VERIFIED
     (see backend/evaluate_ton_iot.py). Otherwise the report says it is not
     available.

  3. LABELLED REPLAY (only if a replay ran in this process): metrics from
     the model's predictions on replayed TON_IoT test records versus their
     dataset labels (backend/replay_source.py). export_replay_csv/pdf
     write every replayed record.
"""
import csv
import datetime
import os

from evaluation_results import load_test_evaluation, metric_texts
from alert_text import severity_from_log, severity_text


def _source_of(classification, details):
    if classification.upper().startswith("SIMULATED"):
        return "SIMULATED"
    if classification.upper().startswith("REPLAY") or details.upper().startswith("REPLAY"):
        return "REPLAY"
    return "LIVE"


def _replay_session():
    try:
        from replay_source import current_session
    except Exception:
        return None
    s = current_session()
    return s if (s is not None and s.snapshot()) else None


def session_records(data_store):
    """Newest-first list of dicts from data_store.logs (3- or 4-field tuples)."""
    records = []
    for rec in list(getattr(data_store, "logs", [])):
        ts, cls, score = rec[0], rec[1], rec[2]
        details = rec[3] if len(rec) > 3 else ""
        records.append({
            "timestamp": str(ts),
            "classification": str(cls),
            "dr_score": str(score),
            "source": _source_of(str(cls), str(details)),
            "details": str(details),
        })
    return records


def session_summary(data_store):
    stats = dict(getattr(data_store, "stats", {}))
    return {
        "normal": int(stats.get("normal", 0)),
        "anomaly": int(stats.get("anomaly", 0)),
        "simulated": int(stats.get("simulated", 0)),
        "replay_normal": int(stats.get("replay_normal", 0)),
        "replay_anomaly": int(stats.get("replay_anomaly", 0)),
        "records_kept": len(getattr(data_store, "logs", [])),
    }


def replay_metric_rows(session):
    """[(name, value)] for a labelled replay session: computed from the model's
    predictions and the records' dataset labels, nothing else."""
    m = session.metrics()
    if m is None:
        return []
    cm = m["confusion_matrix"]

    def pct(v):
        return "n/a" if v != v else f"{v * 100:.2f}%"
    rows = [("Records replayed", f"{len(session.snapshot())} of {session.total}"),
            ("TN", cm["tn"]), ("FP", cm["fp"]), ("FN", cm["fn"]), ("TP", cm["tp"]),
            ("Accuracy", pct(m["accuracy"])), ("Precision", pct(m["precision"])),
            ("Recall (Detection Rate)", pct(m["recall"])), ("F1-Score", pct(m["f1"])),
            ("False Positive Rate", pct(m["fpr"]))]
    rows.append(("ROC-AUC", "n/a (see offline evaluation)" if m["roc_auc"] != m["roc_auc"] or len(session.snapshot()) < 200
                 else f"{m['roc_auc']:.4f} (small sample; the offline evaluation is the main figure)"))
    return rows


def _replay_header_rows(session):
    meta = session.meta
    return [("Source", meta.get("source", "TON_IoT Replay")),
            ("Dataset", meta.get("dataset_path", "")),
            ("Dataset sha256", meta.get("dataset_sha256", "")),
            ("Split", meta.get("split", "")),
            ("Scenario seed", meta.get("seed", "")),
            ("Decision rule", f"anomaly if anomaly_score > {session.threshold:.6f} (trained threshold, no live gate)"),
            ("Equivalent reconstruction-MSE cut-off",
             f"{session.mse_cutoff:.4f}" if session.mse_cutoff else "n/a")]


REPLAY_FIELDS = ["seq", "timestamp", "segment", "row_index", "true_type", "ground_truth", "prediction",
                 "outcome", "correct", "anomaly_score", "threshold", "reconstruction_error", "dr_score"]


def export_replay_csv(path, session):
    """Every replayed record: ground truth and model decision in separate columns."""
    from dataclasses import asdict
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["CyberSentry labelled replay report", datetime.datetime.now().isoformat(timespec="seconds")])
        for k, v in _replay_header_rows(session):
            w.writerow([k, v])
        w.writerow([])
        w.writerow(["REPLAY METRICS (model predictions vs dataset labels)"])
        for k, v in replay_metric_rows(session):
            w.writerow([k, v])
        w.writerow([])
        w.writerow(["Per type", "replayed", "flagged as anomaly", "flagged rate"])
        for t, d in sorted(session.per_type().items()):
            w.writerow([t, d["n"], d["flagged"], f"{d['flagged_rate']:.4f}"])
        w.writerow([])
        w.writerow(REPLAY_FIELDS)
        for r in session.snapshot():
            d = asdict(r)
            w.writerow([d[k] for k in REPLAY_FIELDS])
    return path


def export_replay_pdf(path, session, max_rows=120):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    styles = getSampleStyleSheet()
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#164979")),
                       ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                       ("FONTSIZE", (0, 0), (-1, -1), 7)])
    story = [Paragraph("CyberSentry Labelled Replay Report", styles["Title"]),
             Paragraph("Recorded, labelled TON_IoT test records replayed through the deployed MAD-GAN "
                       "pipeline. Ground truth comes from the dataset; predictions come from the model.",
                       styles["Italic"]), Spacer(1, 6)]
    story.append(Table([["Item", "Value"]] + [[k, Paragraph(escape(str(v)), styles["BodyText"])]
                                              for k, v in _replay_header_rows(session)],
                       colWidths=[150, 370], style=grid))
    story.append(Spacer(1, 8))
    m = session.metrics()
    if m:
        cm = m["confusion_matrix"]
        story.append(KeepTogether([
            Paragraph("Replay metrics", styles["Heading2"]),
            Table([["", "Predicted normal", "Predicted anomaly"],
                   ["Actual normal", f"TN {cm['tn']}", f"FP {cm['fp']}"],
                   ["Actual attack", f"FN {cm['fn']}", f"TP {cm['tp']}"]], style=grid),
            Spacer(1, 4),
            Table([["Metric", "Value"]] + [[k, str(v)] for k, v in replay_metric_rows(session)],
                  repeatRows=1, style=grid)]))
        prow = [["Type", "Replayed", "Flagged", "Rate"]]
        for t, d in sorted(session.per_type().items()):
            prow.append([t, d["n"], d["flagged"], f"{d['flagged_rate'] * 100:.1f}%"])
        story += [Spacer(1, 6), Table(prow, repeatRows=1, style=grid)]
    else:
        story.append(Paragraph("Replay metrics", styles["Heading2"]))
    rows = [["#", "Row", "Truth (type)", "Model", "Score", "Thr.", "MSE", "Result"]]
    for r in session.snapshot()[:max_rows]:
        rows.append([r.seq, r.row_index, f"{r.ground_truth} ({r.true_type})", r.prediction,
                     f"{r.anomaly_score:.4f}", f"{r.threshold:.4f}", f"{r.reconstruction_error:.4f}", r.outcome])
    # The records table is long and splits across pages; the heading stays with its first rows.
    story += [Spacer(1, 8),
              Paragraph("Records (ground truth and model prediction shown separately)", styles["Heading2"],),
              Table(rows, repeatRows=1, style=grid)]
    story[-2].keepWithNext = True
    if len(session.snapshot()) > max_rows:
        story.append(Paragraph(f"First {max_rows} of {len(session.snapshot())} records; the CSV export has all of them.",
                               styles["Italic"]))
    off, info = load_test_evaluation()
    off_part = [Paragraph("Offline evaluation (full TON_IoT test split)", styles["Heading2"]),
                Paragraph(escape(info["source_line"] if off else str(info)), styles["Normal"])]
    if off:
        off_part += [Spacer(1, 4),
                     Table([list(metric_texts(off).keys()), list(metric_texts(off).values())], style=grid)]
    story += [Spacer(1, 8), KeepTogether(off_part)]
    SimpleDocTemplate(path, pagesize=A4, title="CyberSentry Labelled Replay Report").build(story)
    return path


ALERT_COLUMNS = ["first_seen", "timestamp", "anomaly_type", "evidence_strength", "anomaly_name", "explanation",
                 "src_ip", "dst_ip", "proto", "severity", "anomaly_score", "threshold", "dr_score", "anomalous_flows",
                 "suggested_action"]


def confirmed_alerts(data_store):
    """The live engine's confirmed alerts (v2), oldest first. Empty for v1, which has no incidents."""
    return sorted(list(getattr(data_store, "alerts", []) or []), key=lambda a: str(a.get("first_seen", "")))


# ------------------------------------------------------------------------------------------------
# Report sections (panel recommendation 5): the user chooses what to include before exporting.
# Each section is built by its own function, reused by CyberSentry_single.py for its own reports.
# ------------------------------------------------------------------------------------------------
SECTION_LABELS = {
    "header": "Report title and generation information",
    "device": "Device and network interface (device name, interface, local IP, MAC)",
    "session": "Live session summary (decision counts)",
    "urgency": "Alert summary by urgency",
    "alerts": "Detailed alert records (urgency, suspected category, evidence, severity, DR-Score)",
    "decisions": "Latest detections / connection records",
    "protocols": "Protocol distribution (live decisions)",
    "pipeline": "Detection pipeline health",
    "offline": "Offline model evaluation (labelled TON_IoT test split)",
    "replay": "Labelled TON_IoT replay results",
}
LEGACY_SECTIONS = ("header", "session", "decisions", "alerts", "offline", "replay")


def protocol_counts(data_store):
    """Live (not replay / simulated) decisions in store.logs by protocol, from the 'Proto: n' detail."""
    import re
    names = {"6": "TCP", "17": "UDP", "1": "ICMP"}
    counts = {}
    for r in session_records(data_store):
        if r["source"] != "LIVE":
            continue
        m = re.search(r"Proto:\s*(\d+)", r["details"])
        key = names.get(m.group(1), "Other") if m else "Other"
        counts[key] = counts.get(key, 0) + 1
    return counts


def pipeline_rows(metrics):
    """[(label, value)] from the live engine's metrics snapshot (empty when no live session ran)."""
    m = metrics or {}
    if not m:
        return []
    lat = m.get("decision_latency_s", {}) or {}
    inf = m.get("inference_per_flow_s", {}) or {}

    def ms(v):
        return "n/a" if v is None else f"{v * 1000:.1f} ms"
    lat_mean = "n/a" if lat.get("mean") is None else f"{lat['mean']:.1f} s"
    return [("Model", m.get("model", "")),
            ("Packets captured / processed", f"{m.get('packets_captured', 0):,} / {m.get('packets_processed', 0):,}"),
            ("Packets dropped (queue full)", f"{m.get('packets_dropped_queue_full', 0):,}"),
            ("Connections (flows) scored", f"{m.get('flows_scored', 0):,}"),
            ("Anomalous / normal decisions", f"{m.get('anomalous_decisions', 0):,} / {m.get('normal_decisions', 0):,}"),
            ("Confirmed alerts", f"{m.get('alerts_confirmed', 0):,}"),
            ("Inference time per flow (mean)", ms(inf.get("mean"))),
            ("Decision latency (mean / max, includes idle timeout)",
             f"{lat_mean} / {lat.get('max', 0) or 0:.1f} s"),
            ("Uptime", f"{m.get('uptime_s', 0)} s")]


def urgency_counts(alerts):
    from alert_urgency import count_by_level
    return count_by_level(alerts)


def available_sections(data_store, device_rows=None):
    """[(key, label, available, default_on, note)] for the report-contents dialog of dashboard.py."""
    alerts = confirmed_alerts(data_store)
    test, _ = load_test_evaluation()
    has_logs = bool(getattr(data_store, "logs", []))
    metrics = getattr(data_store, "live_metrics", {}) or {}
    avail = {"header": (True, True, ""),
             "device": (bool(device_rows), True, ""),
             "session": (True, True, ""),
             "urgency": (bool(alerts), True, "" if alerts else "no confirmed alerts yet"),
             "alerts": (bool(alerts), True, "" if alerts else "no confirmed alerts yet"),
             "decisions": (has_logs, True, "" if has_logs else "no decisions yet"),
             "protocols": (bool(protocol_counts(data_store)), False, "" if protocol_counts(data_store)
                           else "no live decisions yet"),
             "pipeline": (bool(metrics), False, "" if metrics else "monitoring has not run yet"),
             "offline": (bool(test), True, "" if test else "no verified evaluation file"),
             "replay": (_replay_session() is not None, True, "" if _replay_session() is not None
                        else "no replay run in this session")}
    return [(k, SECTION_LABELS[k]) + avail[k] for k in SECTION_LABELS]


def _wanted(sections):
    return set(LEGACY_SECTIONS) if sections is None else set(sections)


def write_device_csv(w, device_rows, user=None):
    w.writerow(["DEVICE AND NETWORK INTERFACE (this computer only; other devices are not identified)"])
    for k, v in device_rows or []:
        w.writerow([k, v])
    if user:
        w.writerow(["Signed-in user", f"{user.get('username', '')} ({user.get('role', '')})"])
    w.writerow([])


def write_urgency_csv(w, alerts):
    c = urgency_counts(alerts)
    w.writerow(["ALERT SUMMARY BY URGENCY (triage aid from recorded evidence; not a confirmed-harm rating)"])
    for k in ("Total", "Critical", "High", "Medium", "Low"):
        w.writerow([k, c.get(k, 0)])
    w.writerow([])


def write_protocols_csv(w, counts):
    w.writerow(["PROTOCOL DISTRIBUTION (live decisions kept in this session)"])
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        w.writerow([k, v])
    w.writerow([])


def write_pipeline_csv(w, rows):
    w.writerow(["DETECTION PIPELINE HEALTH (live engine metrics)"])
    for k, v in rows:
        w.writerow([k, v])
    w.writerow([])


def write_offline_csv(w):
    test, info = load_test_evaluation()
    w.writerow(["OFFLINE EVALUATION (labelled TON_IoT test split)"])
    w.writerow(["Note", "Measured offline on the labelled dataset, not on live traffic"])
    if test:
        w.writerow(["Source", info["source_line"]])
        w.writerow(["Dataset", info["dataset"], "sha256 " + info["dataset_sha256"]])
        cm = test["confusion_matrix"]
        for k in ("tn", "fp", "fn", "tp"):
            w.writerow([k.upper(), cm[k]])
        for name, value in metric_texts(test).items():
            w.writerow([name, value])
        for attack, v in test.get("per_type", {}).items():
            w.writerow([f"Flagged rate: {attack}", f"{v['flagged_rate']:.4f}", f"n={v['n']}"])
    else:
        w.writerow([info])


def export_csv(path, data_store, interface="", generated_by="CyberSentry", sections=None, device_rows=None,
               user=None):
    """sections: keys from SECTION_LABELS (None = the original report content)."""
    from alert_urgency import urgency_level
    want = _wanted(sections)
    now = datetime.datetime.now().isoformat(timespec="seconds")
    summary = session_summary(data_store)

    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if "header" in want:
            w.writerow(["CyberSentry report", now, generated_by])
            w.writerow(["Interface", interface])
            w.writerow(["Sections", "; ".join(SECTION_LABELS[k] for k in SECTION_LABELS if k in want)])
            w.writerow([])
        if "device" in want and device_rows:
            write_device_csv(w, device_rows, user)
        if "session" in want:
            w.writerow(["LIVE SESSION (model decisions, no ground-truth labels)"])
            w.writerow(["Normal decisions", summary["normal"]])
            w.writerow(["Anomaly decisions", summary["anomaly"]])
            w.writerow(["Simulated records (random test feed, not model output)", summary["simulated"]])
            w.writerow(["Replay decisions (labelled TON_IoT records, see REPLAY section)",
                        summary["replay_normal"] + summary["replay_anomaly"]])
            w.writerow([])
        alerts = confirmed_alerts(data_store)
        if "urgency" in want and alerts:
            write_urgency_csv(w, alerts)
        if "decisions" in want:
            w.writerow(["timestamp", "classification", "dr_score", "source", "details", "severity"])
            for r in session_records(data_store):
                sev = severity_from_log((r["timestamp"], r["classification"], r["dr_score"], r["details"])) or "-"
                w.writerow([r["timestamp"], r["classification"], r["dr_score"], r["source"], r["details"], sev])
            w.writerow([])
        if "alerts" in want:
            w.writerow(["CONFIRMED ALERTS (one per incident; anomaly_type is a SUSPECTED category from observed "
                        "behaviour with its evidence strength, not a confirmed attack; severity = how far the highest "
                        "anomaly score is above the trained threshold; urgency = triage aid from recorded evidence)"])
            w.writerow(ALERT_COLUMNS + ["urgency", "source_mac"])
            for a in alerts:
                w.writerow([severity_text(a.get("anomaly_score"), a.get("threshold")) if k == "severity"
                            else a.get(k, "") for k in ALERT_COLUMNS] + [urgency_level(a),
                                                                         a.get("src_mac") or "Unavailable"])
            w.writerow([])
        if "protocols" in want and protocol_counts(data_store):
            write_protocols_csv(w, protocol_counts(data_store))
        if "pipeline" in want and pipeline_rows(getattr(data_store, "live_metrics", {})):
            write_pipeline_csv(w, pipeline_rows(getattr(data_store, "live_metrics", {})))
        if "offline" in want:
            write_offline_csv(w)
        replay = _replay_session()
        if "replay" in want and replay is not None:
            w.writerow([])
            w.writerow(["LABELLED REPLAY (TON_IoT test records; model predictions vs dataset labels)"])
            for k, v in _replay_header_rows(replay) + replay_metric_rows(replay):
                w.writerow([k, v])
    return path


def pdf_kit():
    """(styles, grid TableStyle, flowable classes, escape) shared by both apps' PDF builders."""
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import KeepTogether, Paragraph, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#164979")),
                       ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                       ("FONTSIZE", (0, 0), (-1, -1), 8),
                       ("VALIGN", (0, 0), (-1, -1), "TOP")])
    return getSampleStyleSheet(), grid, (KeepTogether, Paragraph, Spacer, Table), escape


def pdf_device_section(title, device_rows, user=None):
    styles, grid, (KeepTogether, Paragraph, Spacer, Table), escape = pdf_kit()
    rows = [["Item", "Value"]] + [[k, Paragraph(escape(str(v)), styles["BodyText"])] for k, v in device_rows or []]
    if user:
        rows.append(["Signed-in user", f"{user.get('username', '')} ({user.get('role', '')})"])
    return [KeepTogether([Paragraph(title, styles["Heading2"]),
                          Paragraph("The computer running CyberSentry and the interface it captures from. Other "
                                    "devices on the network are not identified.", styles["Italic"]),
                          Spacer(1, 4), Table(rows, colWidths=[170, 350], style=grid)]), Spacer(1, 10)]


def pdf_urgency_section(title, alerts):
    styles, grid, (KeepTogether, Paragraph, Spacer, Table), escape = pdf_kit()
    c = urgency_counts(alerts)
    return [KeepTogether([Paragraph(title, styles["Heading2"]),
                          Paragraph("Confirmed alerts by urgency. Urgency ranks alerts for attention from recorded "
                                    "evidence (severity, incident size, suspected behaviour); it is not a "
                                    "confirmed-harm rating and does not change any detection decision.",
                                    styles["Italic"]), Spacer(1, 4),
                          Table([["Total", "Critical", "High", "Medium", "Low"],
                                 [c["Total"], c["Critical"], c["High"], c["Medium"], c["Low"]]], style=grid)]),
            Spacer(1, 10)]


def pdf_alert_section(title, alerts):
    from alert_urgency import sort_by_urgency, urgency_level
    styles, grid, (KeepTogether, Paragraph, Spacer, Table), escape = pdf_kit()
    head = ["Urgency", "First seen /\nlast update", "Suspected category\n(evidence)", "Pattern", "Explanation",
            "Severity\n/ DR"]
    rows = [head]
    for a in sort_by_urgency(alerts):
        rows.append([urgency_level(a),
                     Paragraph(escape(f"{a.get('first_seen', '')} / {a.get('timestamp', '')}"), styles["BodyText"]),
                     Paragraph(escape(f"{a.get('anomaly_type', '')} ({str(a.get('evidence_strength', '')).lower()})"),
                               styles["BodyText"]),
                     Paragraph(escape(f"{a.get('anomaly_name', '')}: {a.get('src_ip', '')} -> {a.get('dst_ip', '')} "
                                      f"({a.get('proto', '')}), {a.get('anomalous_flows', '')} connection(s); "
                                      f"source MAC {a.get('src_mac') or 'Unavailable'}"),
                               styles["BodyText"]),
                     Paragraph(escape(str(a.get("explanation", ""))), styles["BodyText"]),
                     f"{severity_text(a.get('anomaly_score'), a.get('threshold'))}\n"
                     f"{float(a.get('dr_score', 0) or 0):.2f}"])
    if len(rows) == 1:
        rows.append(["-", "-", "-", "-", "No confirmed alerts in this session", "-"])
    widths = [48, 70, 80, 95, 170, 42]
    intro = [Paragraph(title, styles["Heading2"]),
             Paragraph("One row per incident, most urgent first. The suspected category (\"Possible ...\") is a "
                       "heuristic description of the observed behaviour with its evidence strength; it is not a "
                       "confirmed attack. Severity = how far the highest anomaly score is above the trained "
                       "threshold; the DR-Score is shown separately.", styles["Italic"]), Spacer(1, 4)]
    out = [KeepTogether(intro + [Table(rows[:2], colWidths=widths, repeatRows=1, style=grid)])]
    if len(rows) > 2:
        out.append(Table([rows[0]] + rows[2:], colWidths=widths, repeatRows=1, style=grid))
    return out + [Spacer(1, 10)]


def pdf_table_section(title, note, rows, widths=(220, 300)):
    styles, grid, (KeepTogether, Paragraph, Spacer, Table), escape = pdf_kit()
    data = [["Item", "Value"]] + [[k, Paragraph(escape(str(v)), styles["BodyText"])] for k, v in rows]
    return [KeepTogether([Paragraph(title, styles["Heading2"])] +
                         ([Paragraph(note, styles["Italic"])] if note else []) +
                         [Spacer(1, 4), Table(data, colWidths=list(widths), style=grid)]), Spacer(1, 10)]


def pdf_offline_section(title):
    styles, grid, (KeepTogether, Paragraph, Spacer, Table), escape = pdf_kit()
    test, info = load_test_evaluation()
    part = [Paragraph(title, styles["Heading2"]),
            Paragraph("Offline evaluation of the deployed model on the held-out, labelled TON_IoT test split. "
                      "These figures are not measured on live traffic.", styles["Italic"])]
    out = []
    if test:
        cm = test["confusion_matrix"]
        part += [Paragraph(escape(info["source_line"] + f"; dataset {info['dataset']} "
                                  f"(sha256 {info['dataset_sha256']}...)"), styles["Normal"]),
                 Spacer(1, 6),
                 Table([["", "Predicted normal", "Predicted anomaly"],
                        ["Actual normal", f"TN {cm['tn']:,}", f"FP {cm['fp']:,}"],
                        ["Actual anomaly", f"FN {cm['fn']:,}", f"TP {cm['tp']:,}"]], style=grid),
                 Spacer(1, 6),
                 Table([list(metric_texts(test).keys()), list(metric_texts(test).values())], style=grid)]
        out.append(KeepTogether(part))
        per_type = test.get("per_type", {})
        if per_type:
            prow = [["Traffic type", "Rows", "Flagged as anomaly"]]
            for t, v in per_type.items():
                prow.append([t, f"{v['n']:,}", f"{v['flagged_rate'] * 100:.2f}%"])
            out += [Spacer(1, 6), Table(prow, repeatRows=1, style=grid)]
    else:
        out.append(KeepTogether(part + [Paragraph(escape(str(info)), styles["Normal"])]))
    return out + [Spacer(1, 10)]


def export_pdf(path, data_store, interface="", generated_by="CyberSentry", max_rows=60, sections=None,
               device_rows=None, user=None):
    """sections: keys from SECTION_LABELS (None = the original report content). Sections are numbered in
    the order they appear; sections without data are left out rather than printed empty."""
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate

    styles, grid, (KeepTogether, Paragraph, Spacer, Table), escape = pdf_kit()
    want = _wanted(sections)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summary = session_summary(data_store)
    alerts = confirmed_alerts(data_store)
    number = [0]

    def title(text):
        number[0] += 1
        return f"{number[0]}. {text}"

    story = [Paragraph("CyberSentry Detection Report", styles["Title"])]
    if "header" in want:
        story += [Paragraph(escape(f"Generated {now} by {generated_by}. Interface: {interface or 'n/a'}"),
                            styles["Normal"]),
                  Paragraph(escape("Included: " + "; ".join(SECTION_LABELS[k] for k in SECTION_LABELS
                                                           if k in want and k != "header")), styles["Italic"])]
    story.append(Spacer(1, 10))

    if "device" in want and device_rows:
        story += pdf_device_section(title("Device and network interface"), device_rows, user)

    if "session" in want:
        story += [KeepTogether([
            Paragraph(title("Live session (model decisions)"), styles["Heading2"]),
            Paragraph("Live traffic has no ground-truth labels, so this section counts decisions only. "
                      "It is not an accuracy measurement.", styles["Italic"]),
            Table([["Normal decisions", "Anomaly decisions", "Simulated records (not model output)",
                    "Replay decisions"],
                   [summary["normal"], summary["anomaly"], summary["simulated"],
                    summary["replay_normal"] + summary["replay_anomaly"]]], style=grid)]), Spacer(1, 10)]

    if "urgency" in want and alerts:
        story += pdf_urgency_section(title("Alert summary by urgency"), alerts)

    if "decisions" in want:
        rows = [["Timestamp", "Decision", "Severity\n/ DR-Score", "Source", "Details"]]
        for r in session_records(data_store)[:max_rows]:
            sev = severity_from_log((r["timestamp"], r["classification"], r["dr_score"], r["details"])) or "-"
            rows.append([r["timestamp"], r["classification"], f"{sev}\n{r['dr_score']}", r["source"],
                         Paragraph(escape(r["details"][:160]), styles["BodyText"])])
        if len(rows) == 1:
            rows.append(["-", "-", "-", "-", "No records in this session"])
        story += [Paragraph(title("Latest detections (connection records)"), styles["Heading2"]),
                  Table(rows, colWidths=[90, 80, 50, 55, 245], repeatRows=1, style=grid),
                  Paragraph(escape(f"Newest {min(max_rows, summary['records_kept'])} of "
                                   f"{summary['records_kept']} kept records."), styles["Italic"]),
                  Spacer(1, 10)]
        story[-4].keepWithNext = True

    if "alerts" in want:
        story += pdf_alert_section(title("Confirmed alerts (live)"), alerts)

    if "protocols" in want and protocol_counts(data_store):
        counts = protocol_counts(data_store)
        story += pdf_table_section(title("Protocol distribution (live decisions)"),
                                   "Live decisions kept in this session, by protocol (replay and simulated "
                                   "records excluded).", sorted(counts.items(), key=lambda kv: -kv[1]))

    prow = pipeline_rows(getattr(data_store, "live_metrics", {}))
    if "pipeline" in want and prow:
        story += pdf_table_section(title("Detection pipeline health"),
                                   "Live engine metrics: capture, flow scoring and alerting.", prow)

    if "offline" in want:
        story += pdf_offline_section(title("Offline evaluation (labelled TON_IoT test split)"))

    replay = _replay_session()
    if "replay" in want and replay is not None:
        story += [KeepTogether([
            Paragraph(title("Labelled replay (TON_IoT test records)"), styles["Heading2"]),
            Paragraph("Model predictions on replayed, labelled records compared with the dataset labels. "
                      "Replay timestamps are the time each record was replayed; the dataset has no original "
                      "timestamps. Use the replay window's own export for every record.", styles["Italic"]),
            Spacer(1, 6),
            Table([["Item", "Value"]] + [[k, Paragraph(escape(str(v)), styles["BodyText"])]
                                         for k, v in _replay_header_rows(replay) + replay_metric_rows(replay)],
                  colWidths=[170, 350], repeatRows=1, style=grid)])]

    SimpleDocTemplate(path, pagesize=A4, title="CyberSentry Detection Report").build(story)
    return path


def default_report_path(extension, folder=None):
    folder = folder or os.path.join(os.path.expanduser("~"), "Documents")
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(folder, f"CyberSentry_Report_{stamp}.{extension}")
