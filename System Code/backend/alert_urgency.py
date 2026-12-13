"""
alert_urgency.py - urgency of a CONFIRMED alert, for prioritising the alert list
(panel recommendation 2, 2026-12-10).

Presentation only. It reads an alert record that the unchanged pipeline already produced and never
changes a detection decision, an alert, a score, a threshold or the DR-Score. Every confirmed alert
gets a level; nothing is suppressed.

The urgency is a documented points score built from evidence the system already records:

  1. Severity of the alert (alert_text.severity_of: how far its highest ANOMALY SCORE is above the
     trained threshold): Low 0, Medium 1, High 2, Critical 3 points.
  2. Scale of the incident (anomalous connections grouped into it): >= 100 -> 2 points, >= 20 -> 1 point.
  3. Suspected behaviour (backend/suspected_category.py), only when its evidence strength is at least
     Moderate: Possible DDoS / Possible DoS 2 points; Possible Port Scanning, Unusual Traffic Volume,
     Suspicious Connection Activity 1 point. Possible Brute Force (always Weak evidence) 1 point.
     Unclassified Anomaly 0 points.

  Level: >= 6 Critical, >= 4 High, >= 2 Medium, otherwise Low.
  Guard: an alert with no suspected behaviour (Unclassified / Insufficient evidence) is at most High,
  so "Critical" always rests on a concrete, evidence-backed pattern and never on a score alone.

The DR-Score is deliberately NOT used: it is a display value (compressed range, discriminator-based)
and the severity already reflects the score that made the decision.

All numbers are in RULES. They can be overridden, without code changes, by an optional
System Code/config/alert_urgency.json with the same keys (missing keys keep their defaults).
Urgency is a triage aid for the operator, not a measure of confirmed harm.
"""
import json
import os

try:
    from alert_text import severity_of
except ImportError:  # pragma: no cover - alert_text is part of the backend
    severity_of = None

LEVELS = ("Critical", "High", "Medium", "Low")               # most urgent first
RANK = {name: i for i, name in enumerate(LEVELS)}
COLORS = {"Critical": "#FF3B30", "High": "#FF9500", "Medium": "#FFD60A", "Low": "#5AC8FA"}
BADGES = {"Critical": "▲▲ CRITICAL", "High": "▲ HIGH", "Medium": "● MEDIUM", "Low": "▽ LOW"}

RULES = {
    "severity_points": {"Low": 0, "Medium": 1, "High": 2, "Critical": 3},
    "scale_steps": [[100, 2], [20, 1]],
    "category_points": {"Possible DDoS": 2, "Possible DoS": 2, "Possible Port Scanning": 1,
                        "Unusual Traffic Volume": 1, "Suspicious Connection Activity": 1,
                        "Possible Brute Force": 1, "Unclassified Anomaly": 0},
    "min_strength_for_category": ["Strong", "Moderate"],
    "weak_ok_categories": ["Possible Brute Force"],
    "level_cutoffs": {"Critical": 6, "High": 4, "Medium": 2},
    "unclassified_max_level": "High",
}
SETTINGS_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "config", "alert_urgency.json")


def load_rules(path=SETTINGS_PATH):
    rules = json.loads(json.dumps(RULES))
    try:
        with open(path, encoding="utf-8") as fh:
            user = json.load(fh)
        if isinstance(user, dict):
            rules.update({k: v for k, v in user.items() if k in rules})
    except (OSError, ValueError):
        pass
    return rules


_RULES = load_rules()


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def urgency_of(alert, rules=None):
    """{'level', 'score', 'reasons': [...]} for an alert dict (live_engine alert record, or an equivalent
    dict with anomaly_score, threshold, anomalous_flows, anomaly_type, evidence_strength). Missing fields
    simply contribute nothing; they are reported in the reasons."""
    r = rules or _RULES
    a = alert or {}
    reasons, score = [], 0

    sev = None
    score_v, thr = _num(a.get("anomaly_score")), _num(a.get("threshold"))
    if severity_of is not None and score_v is not None and thr is not None:
        sev = severity_of(score_v, thr)
    if sev:
        pts = int(r["severity_points"].get(sev, 0))
        score += pts
        reasons.append(f"Severity {sev}: highest anomaly score {score_v - thr:+.3f} above the trained threshold "
                       f"(+{pts})")
    else:
        reasons.append("Severity unavailable (no anomaly score recorded) (+0)")

    flows = _num(a.get("anomalous_flows"))
    if flows is not None:
        pts = 0
        for minimum, p in sorted(r["scale_steps"], key=lambda s: -s[0]):
            if flows >= minimum:
                pts = int(p)
                break
        score += pts
        reasons.append(f"{int(flows)} anomalous connection(s) grouped in this incident (+{pts})")
    else:
        reasons.append("Incident size unavailable (+0)")

    category = a.get("anomaly_type") or "Unclassified Anomaly"
    strength = a.get("evidence_strength") or "Insufficient"
    pts = 0
    if category in r["category_points"] and (strength in r["min_strength_for_category"]
                                             or category in r["weak_ok_categories"]):
        pts = int(r["category_points"][category])
    score += pts
    reasons.append(f"Suspected behaviour: {category} ({str(strength).lower()} evidence; heuristic, not a "
                   f"confirmed attack) (+{pts})")

    level = "Low"
    for name in ("Critical", "High", "Medium"):
        if score >= int(r["level_cutoffs"][name]):
            level = name
            break
    cap = r.get("unclassified_max_level")
    if pts == 0 and cap in RANK and RANK[level] < RANK[cap]:
        reasons.append(f"Capped at {cap}: no specific suspected behaviour supports a higher urgency")
        level = cap
    return {"level": level, "score": score, "reasons": reasons}


def urgency_level(alert):
    return urgency_of(alert)["level"]


def sort_by_urgency(alerts):
    """Most urgent first; within a level, most recently updated first. Returns a new list."""
    return sorted(list(alerts or []),
                  key=lambda a: (RANK[urgency_level(a)], _neg_time(a.get("timestamp", ""))))


def _neg_time(ts):
    # newest first without parsing: invert characters of the fixed 'YYYY-MM-DD HH:MM:SS' string
    return "".join(chr(255 - ord(c)) for c in str(ts))


def count_by_level(alerts):
    counts = {name: 0 for name in LEVELS}
    for a in alerts or []:
        counts[urgency_level(a)] += 1
    counts["Total"] = sum(counts[n] for n in LEVELS)
    return counts
