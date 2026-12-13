"""
evaluation_results.py
---------------------
Single source for the offline (labelled) evaluation shown on the Reports
pages: the confusion matrix, Accuracy/Precision/Recall/F1/ROC-AUC, FPR.

These numbers can only come from data/evaluation/ton_iot_evaluation.json,
written by backend/evaluate_ton_iot.py from the labelled TON_IoT test split.
Live traffic has no ground-truth labels, so live monitoring never produces
a confusion matrix. When no VERIFIED evaluation file exists, callers get
None and show "not available" instead of numbers.
"""
import json
import os

SYSTEM_CODE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVALUATION_PATH = os.path.join(SYSTEM_CODE, "data", "evaluation", "ton_iot_evaluation.json")

NOT_AVAILABLE_TEXT = (
    "Not available: no verified offline evaluation yet.\n"
    "Run: run_cybersentry.ps1 evaluate \"<TON_IoT train_test_network CSV>\""
)


def load_test_evaluation(path=EVALUATION_PATH):
    """
    Returns (test_metrics_dict, info_dict) for a VERIFIED evaluation, or
    (None, reason_text). test_metrics_dict has confusion_matrix, accuracy,
    precision, recall, f1, roc_auc, fpr, fnr, per_type, n...
    """
    if not os.path.exists(path):
        return None, NOT_AVAILABLE_TEXT
    try:
        with open(path, encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError) as exc:
        return None, f"Not available: could not read {path} ({exc})"

    if report.get("status") != "VERIFIED":
        return None, ("Not available: the evaluation file is UNVERIFIED (its test split could not be "
                      "matched to the model's training split), so it is not shown as a result.")

    test = report.get("results", {}).get("test")
    if not test:
        return None, "Not available: evaluation file has no test results."

    info = {
        "generated_at": report.get("generated_at", "?"),
        "dataset": os.path.basename(report.get("dataset", {}).get("path", "?")),
        "dataset_sha256": report.get("dataset", {}).get("sha256", "")[:12],
        "threshold": report.get("model", {}).get("threshold"),
        "source_line": (f"Offline TON_IoT test split, n={test.get('n')} "
                        f"({report.get('generated_at', '?')}, VERIFIED)"),
    }
    return test, info


def confusion_cell_texts(test):
    """['TN: ...', 'FP: ...', 'FN: ...', 'TP: ...'] or n/a placeholders."""
    if not test:
        return ["TN: n/a", "FP: n/a", "FN: n/a", "TP: n/a"]
    cm = test["confusion_matrix"]
    return [f"TN: {cm['tn']:,}", f"FP: {cm['fp']:,}", f"FN: {cm['fn']:,}", f"TP: {cm['tp']:,}"]


def metric_texts(test):
    """Display strings for the offline metric cards (n/a when unavailable)."""
    if not test:
        return {k: "n/a" for k in ("Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC", "FPR/FNR")}

    def pct(v):
        return "n/a" if v != v else f"{v * 100:.2f}%"   # v != v is NaN

    return {
        "Accuracy": pct(test["accuracy"]),
        "Precision": pct(test["precision"]),
        "Recall": pct(test["recall"]),
        "F1-Score": pct(test["f1"]),
        "ROC-AUC": "n/a" if test["roc_auc"] != test["roc_auc"] else f"{test['roc_auc']:.4f}",
        "FPR/FNR": f"FPR {pct(test['fpr'])} / FNR {pct(test['fnr'])}",
    }
