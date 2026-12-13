"""
alert_text.py - suggested action shown next to an anomaly decision in dashboard.py.

CyberSentry's model is binary (normal / anomalous); it never identifies an attack type,
so the suggestion only points the analyst at the flow to inspect. Wording follows the
all-in-one app (CyberSentry_single.build_anomaly_details) so both apps say the same thing.
"""
import re

DEFAULT_ACTION = ("Inspect the source/destination IPs and review the associated "
                  "traffic/session before taking containment action.")

_FLOW = re.compile(r"Flow:\s*(\S+)\s*<->\s*(\S+)")

# Anomaly Type / Explanation (assessor feedback 2026-11-26). Used when the evidence does not show a
# specific behaviour: a single anomalous flow not (yet) grouped into a confirmed alert, the v1 pipeline,
# or an incident whose flows match none of the behaviour rules in alert_aggregator.Incident.
UNCLASSIFIED_TYPE = "Unclassified Anomaly"
UNCLASSIFIED_STRENGTH = "Insufficient"
MODEL_SCOPE_NOTE = ("MAD-GAN flags deviation from learned normal traffic; this type describes the observed "
                    "behaviour and is not a confirmed attack classification.")
# --------------------------------------------------------------------------------------------- severity
# "The degree of anomaly severity for each flagged event" (manuscript, functional requirements).
# Severity comes from the model's ANOMALY SCORE, the same number that makes the decision
# (anomaly score > trained threshold), so a flagged event can never look harmless and an
# unflagged one never gets a severity. The DR-Score is still displayed, as its own number.
# Levels = how far the anomaly score is above the threshold. The cut-offs are the 25th, 75th and
# 95th percentiles of that margin over the flagged records of the TON_IoT VALIDATION split
# (original model; never tuned on the test split):
#   Low < 0.1547 <= Medium < 0.1907 <= High < 0.2511 <= Critical
SEVERITY_LEVELS = (("Low", 0.1547, "#4CAF50"), ("Medium", 0.1907, "#FFC107"),
                   ("High", 0.2511, "#FF9800"), ("Critical", float("inf"), "#F44336"))
SEVERITY_BASIS = ("Severity of a flagged event = how far its anomaly score is above the trained threshold "
                  "(Low < 0.155 <= Medium < 0.191 <= High < 0.251 <= Critical; cut-offs from the "
                  "validation split). Events the model did not flag have no severity.")
_LOG_SCORE = re.compile(r"score (-?\d+(?:\.\d+)?) vs (?:threshold )?(-?\d+(?:\.\d+)?)")


def severity_of(anomaly_score, threshold, is_anomaly=True):
    """'Low' | 'Medium' | 'High' | 'Critical' for a flagged event, or None (not flagged / no score)."""
    try:
        margin = float(anomaly_score) - float(threshold)
    except (TypeError, ValueError):
        return None
    if not is_anomaly or margin <= 0:
        return None
    for name, upper, _ in SEVERITY_LEVELS:
        if margin < upper:
            return name
    return SEVERITY_LEVELS[-1][0]


def severity_text(anomaly_score, threshold, is_anomaly=True):
    return severity_of(anomaly_score, threshold, is_anomaly) or "-"


def severity_from_log(log_record):
    """Severity of a data_store.logs record (v2 live or replay entries carry 'score X vs T'); None otherwise."""
    label = str(log_record[1]).upper() if len(log_record) > 1 else ""
    if "ANOMALY" not in label or label.startswith("SIMULATED") or len(log_record) < 4:
        return None
    m = _LOG_SCORE.search(str(log_record[3]))
    return severity_of(m.group(1), m.group(2)) if m else None


def severity_cell(anomaly_score, threshold, dr_score, is_anomaly=True):
    """Table cell: severity of the flagged event, with the DR-Score shown separately."""
    try:
        dr = f"{float(dr_score):.2f}"
    except (TypeError, ValueError):
        dr = "n/a"
    return f"{severity_text(anomaly_score, threshold, is_anomaly)}\n(DR-Score {dr})"


def category_cell(record):
    """Anomaly Type cell text: the suspected category with its evidence strength (both apps' tables)."""
    record = record or {}
    category = record.get("anomaly_type") or UNCLASSIFIED_TYPE
    strength = record.get("evidence_strength") or UNCLASSIFIED_STRENGTH
    return f"{category}\n(evidence: {strength.lower()})"


UNCLASSIFIED_FLOW_EXPLANATION = (
    "This connection's traffic features deviated from the patterns MAD-GAN learned as normal (its anomaly "
    "score was above the trained threshold). It is a single model decision, not a confirmed alert, so there "
    "is no grouped evidence to describe a specific behaviour.")


def dr_label(dr_score, bands):
    """'0.36 (Medium)' using the CALLING app's own DR-Score bands: [(name, upper_bound), ...] ascending."""
    try:
        v = float(dr_score)
    except (TypeError, ValueError):
        return "n/a"
    for name, upper in bands:
        if v < upper:
            return f"{v:.2f} ({name})"
    return f"{v:.2f} ({bands[-1][0]})"


def pipeline_status_text(ids, metrics):
    """One- or two-line live pipeline status for the dashboards (values from live_engine metrics)."""
    if getattr(ids, "PIPELINE", "v1") != "v2":
        return ("Original pipeline (v1): per-packet scoring with start-up calibration. "
                "Select pipeline 'v2' in System Code/config/live_settings.json for flow-based processing and metrics.")
    m = metrics or {}
    if not m:
        return f"Pipeline v2 | model: {getattr(ids, 'model_label', 'original')} | waiting for traffic..."
    lat = m.get("decision_latency_s", {}) or {}
    inf = m.get("inference_per_flow_s", {}) or {}

    def ms(v):
        return "-" if v is None else f"{v * 1000:.0f} ms"
    lat_mean = "-" if lat.get("mean") is None else "%.1f s" % lat["mean"]
    return (f"Pipeline v2 | model: {m.get('model')} | packets captured {m.get('packets_captured', 0):,}, processed "
            f"{m.get('packets_processed', 0):,}, dropped {m.get('packets_dropped_queue_full', 0) + m.get('flows_dropped_queue_full', 0):,} "
            f"| flows active {m.get('active_flows', 0):,}, scored {m.get('flows_scored', 0):,} "
            f"(anomalous {m.get('anomalous_decisions', 0):,} / normal {m.get('normal_decisions', 0):,}) "
            f"| alerts {m.get('alerts_confirmed', 0):,}\n"
            f"Inference {ms(inf.get('mean'))}/flow | decision latency avg "
            f"{lat_mean} (max {lat.get('max', 0):.1f} s, includes flow idle timeout) "
            f"| queues: packets {m.get('packet_queue_depth', 0)}, flows {m.get('flow_queue_depth', 0)}")


def suggested_action(log_record):
    """log_record: data_store.logs tuple (timestamp, classification, score[, details])."""
    label = str(log_record[1]).upper() if len(log_record) > 1 else ""
    details = str(log_record[3]) if len(log_record) > 3 else ""
    if label.startswith("REPLAY"):
        return "Recorded TON_IoT test record (replay): no action needed."
    if label.startswith("SIMULATED"):
        return "Simulated test record (not model output): no action needed."
    m = _FLOW.search(details)
    if m:
        return f"Inspect {m.group(1)} <-> {m.group(2)} and review the session before containment."
    return DEFAULT_ACTION
