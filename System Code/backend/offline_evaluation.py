"""
offline_evaluation.py
----------------------
reports.py's Confusion Matrix and metric cards are described in the
thesis as offline testing output ("Confusion Matrix is a classification
output table generated after offline testing" - Ch. III, Operational
Definition of Terms), not a live feed. This module runs that offline
evaluation once against a labeled test set (the TON_IoT split used in
Ch. III's Model Evaluation section) and returns everything reports.py
needs to fill in its cards and table.

The CSV must have every config.json feature_names column PLUS a label
column (0 = normal, 1 = anomaly) so metrics can be computed. This is
different from data/live_log.csv (which has no ground truth) and from
the CSV used by feature_pipeline.CSVFeatureSource for live replay
(which also has no label column, since real traffic doesn't come
pre-labeled).
"""

import csv

import numpy as np
from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)


def _load_labeled_csv(csv_path, feature_names, label_column="label"):
    X, y = [], []
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            X.append([float(row[name]) for name in feature_names])
            y.append(int(row[label_column]))
    return np.array(X, dtype=float), np.array(y, dtype=int)


def compute_metrics(y_true, y_pred, scores):
    """
    Detection metrics from ground-truth labels (0 normal, 1 anomaly),
    hard predictions and continuous anomaly scores (higher = more
    anomalous). Never call this without real labels.
    """
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    scores = np.asarray(scores, dtype=float)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) else float("nan")
    fnr = fn / (fn + tp) if (fn + tp) else float("nan")

    try:
        auc = roc_auc_score(y_true, scores)
    except ValueError:
        # needs both classes present
        auc = float("nan")

    return {
        "n": int(len(y_true)),
        "n_normal": int((y_true == 0).sum()),
        "n_anomaly": int((y_true == 1).sum()),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),   # = detection rate
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(auc),
        "fpr": float(fpr),
        "fnr": float(fnr),
    }


def evaluate(madgan_manager, csv_path, label_column="label"):
    """
    Runs the full offline evaluation and returns a dict shaped for
    direct use by reports.py:

        {
            "confusion_matrix": {"tn":.., "fp":.., "fn":.., "tp":..},
            "accuracy": .., "precision": .., "recall": .., "f1": ..,
            "roc_auc": .., "fpr": .., "fnr": ..,
            "rows": [ {timestamp-less row, index, prediction, score, label}, ... ]
        }

    `rows` is meant for create_logs_table()'s two visible rows — pick
    a couple of representative (e.g. highest-score) instances from it,
    or the first N in file order.
    """
    feature_names = madgan_manager.feature_names
    X, y_true = _load_labeled_csv(csv_path, feature_names, label_column)

    result = madgan_manager.predict(X)
    y_pred = result["predictions"]
    scores = result["scores"]

    metrics = compute_metrics(y_true, y_pred, scores)

    rows = [
        {
            "index": i,
            "prediction": int(y_pred[i]),
            "label": int(y_true[i]),
            "score": float(scores[i]),
        }
        for i in range(len(y_pred))
    ]

    metrics["rows"] = rows
    return metrics
