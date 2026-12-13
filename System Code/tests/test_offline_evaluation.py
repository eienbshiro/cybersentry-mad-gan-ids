"""
Tests for the offline evaluation tooling (backend/offline_evaluation.py and
backend/evaluate_ton_iot.py). Uses small hand-made arrays and a synthetic
frame in the TON_IoT column layout; no real dataset is needed and none of
these numbers are model results.
"""
import os
import sys
import unittest

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))

from offline_evaluation import compute_metrics  # noqa: E402
import evaluate_ton_iot as E  # noqa: E402

FEATURES = ["src_port", "dst_port", "proto", "duration", "src_bytes", "dst_bytes", "src_pkts",
            "src_ip_bytes", "dst_pkts", "dst_ip_bytes", "total_bytes", "total_pkts", "byte_rate",
            "pkt_rate", "avg_src_pkt_size", "avg_dst_pkt_size", "src_dst_byte_ratio", "src_dst_pkt_ratio"]


def ton_frame(n=200, seed=0):
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({
        "src_ip": "10.0.0.1", "src_port": rng.integers(1024, 65535, n), "dst_ip": "10.0.0.2",
        "dst_port": rng.choice([53, 443], n), "proto": rng.choice(["tcp", "udp", "icmp", "igmp"], n),
        "service": "-", "duration": np.abs(rng.normal(0, 1, n)), "src_bytes": rng.integers(0, 900, n),
        "dst_bytes": rng.integers(0, 900, n), "conn_state": "SF", "missed_bytes": 0,
        "src_pkts": rng.integers(1, 9, n), "src_ip_bytes": rng.integers(28, 2000, n),
        "dst_pkts": rng.integers(0, 9, n), "dst_ip_bytes": rng.integers(0, 2000, n),
        "dns_query": "-", "ssl_version": "-", "http_method": "-", "weird_name": "-",
        "label": [0] * (n // 2) + [1] * (n - n // 2),
        "type": ["normal"] * (n // 2) + ["scanning"] * (n - n // 2),
    })
    return df


class Metrics(unittest.TestCase):

    def test_known_confusion_matrix(self):
        y = [0, 0, 0, 0, 1, 1, 1, 1]
        p = [0, 0, 0, 1, 1, 1, 1, 0]
        s = [0.1, 0.2, 0.3, 0.9, 0.8, 0.7, 0.95, 0.25]
        m = compute_metrics(y, p, s)
        self.assertEqual(m["confusion_matrix"], {"tn": 3, "fp": 1, "fn": 1, "tp": 3})
        self.assertAlmostEqual(m["accuracy"], 0.75)
        self.assertAlmostEqual(m["precision"], 0.75)
        self.assertAlmostEqual(m["recall"], 0.75)
        self.assertAlmostEqual(m["fpr"], 0.25)
        self.assertAlmostEqual(m["fnr"], 0.25)
        # 12 of the 16 (anomaly, normal) pairs are ranked correctly
        self.assertAlmostEqual(m["roc_auc"], 0.75)

    def test_single_class_auc_is_nan(self):
        m = compute_metrics([0, 0], [0, 1], [0.1, 0.9])
        self.assertTrue(np.isnan(m["roc_auc"]))
        self.assertTrue(np.isnan(m["fnr"]))


class TonPreprocess(unittest.TestCase):

    def test_columns_and_proto_map(self):
        features, label, types = E.raw_features(ton_frame())
        self.assertEqual(list(features.columns), FEATURES)
        self.assertTrue(set(features["proto"].unique()) <= {0.0, 1.0, 6.0, 17.0})
        self.assertEqual(int((label == 1).sum()), 100)
        self.assertEqual(set(types), {"normal", "scanning"})

    def test_matches_training_formulas(self):
        df = ton_frame()
        features, _, _ = E.raw_features(df)
        eps = 1e-6
        np.testing.assert_allclose(features["byte_rate"],
                                   (df["src_bytes"] + df["dst_bytes"]) / (df["duration"] + eps))
        np.testing.assert_allclose(features["avg_dst_pkt_size"], df["dst_bytes"] / (df["dst_pkts"] + eps))
        np.testing.assert_allclose(features["src_dst_pkt_ratio"], df["src_pkts"] / (df["dst_pkts"] + 1.0))

    def test_splits_are_disjoint_and_sized_like_training(self):
        features, label, types = E.raw_features(ton_frame(1000))
        splits, X, y = E.rebuild_splits(features, label, types)
        train, val, test = (set(splits[k]) for k in ("train", "val", "test"))
        self.assertFalse(train & val or train & test or val & test)
        self.assertEqual(len(train), 300)              # 60% of 500 normal
        self.assertEqual(len(test), 100 + 450)         # 20% normal + 90% attack
        self.assertTrue((y[splits["train"]] == 0).all())

    def test_split_check_accepts_matching_scaler_and_rejects_other(self):
        features, label, types = E.raw_features(ton_frame(1000))
        splits, X, _ = E.rebuild_splits(features, label, types)
        same = StandardScaler().fit(E.log_space(X[splits["train"]], FEATURES))
        self.assertLess(max(E.verify_against_saved_scaler(X[splits["train"]], FEATURES, same)), 1e-9)
        other = StandardScaler().fit(E.log_space(X[splits["test"]], FEATURES))
        self.assertGreater(max(E.verify_against_saved_scaler(X[splits["train"]], FEATURES, other)), 1e-3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
