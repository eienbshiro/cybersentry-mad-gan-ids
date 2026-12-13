"""Anomaly Type / Explanation (alert_aggregator.Incident.classify): evidence-based, never invented."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
from alert_aggregator import AlertAggregator, FlowDecision  # noqa: E402
from alert_text import UNCLASSIFIED_TYPE  # noqa: E402


def flow(t, port, state="SF", proto=6, src_pkts=5, dst_pkts=5, nbytes=2000.0, anomalous=True, cid=0):
    return FlowDecision(t_decided=t, src_ip="10.0.0.5", src_port=40000 + int(t * 10) % 20000, dst_ip="10.0.0.9",
                        dst_port=port, proto=proto, conn_state=state, end_reason="fin", src_pkts=src_pkts,
                        dst_pkts=dst_pkts, total_bytes=nbytes, duration=0.5, anomaly_score=0.05,
                        reconstruction_error=0.1, dr_score=0.36, threshold=-0.126, model_anomaly=anomalous,
                        conn_id=cid)


def feed(flows):
    agg = AlertAggregator()
    inc = None
    for f in flows:
        i, _ = agg.add(f)
        inc = i or inc
    return agg, inc


class AnomalyTypeTests(unittest.TestCase):
    def test_port_scan_is_suspicious_port_activity(self):
        _, inc = feed([flow(100 + i * 0.1, 1 + i, state="REJ", dst_pkts=1, cid=i + 1) for i in range(30)])
        a_type, why = inc.classify()
        self.assertEqual(a_type, "Suspicious Port Activity")
        self.assertIn("30 different ports", why)
        self.assertIn("30 were refused", why)
        self.assertIn("not a confirmed attack classification", why)
        self.assertEqual(inc.describe()[0], "Anomalous connections to many ports")

    def test_refused_attempts_to_one_port(self):
        _, inc = feed([flow(100 + i, 22, state="REJ", dst_pkts=1, cid=i + 1) for i in range(5)])
        a_type, why = inc.classify()
        self.assertEqual(a_type, "Repeated Connection Attempts")
        self.assertIn("5 were refused", why)
        self.assertEqual(inc.describe()[0], "Repeated refused connections")

    def test_unanswered_attempts(self):
        _, inc = feed([flow(100 + i, 8080, state="S0", dst_pkts=0, cid=i + 1) for i in range(4)])
        a_type, why = inc.classify()
        self.assertEqual(a_type, "Repeated Connection Attempts")
        self.assertIn("4 got no reply", why)

    def test_single_large_transfer(self):
        _, inc = feed([flow(100, 443, nbytes=5_000_000, cid=1)])
        a_type, why = inc.classify()
        self.assertEqual(a_type, "Unusual Traffic Volume")
        self.assertIn("4.8 MB", why)

    def test_high_connection_rate(self):
        _, inc = feed([flow(100 + i * 0.5, 80, cid=i + 1) for i in range(40)])
        a_type, why = inc.classify()
        self.assertEqual(a_type, "High Connection Rate")
        self.assertIn("connections per minute", why)

    def test_no_dominant_behaviour_is_unclassified(self):
        # three ordinary, completed sessions minutes apart: anomalous to the model, but no specific behaviour
        _, inc = feed([flow(100 + i * 25, 443, cid=i + 1) for i in range(3)])
        self.assertTrue(inc.confirmed)
        a_type, why = inc.classify()
        self.assertEqual(a_type, UNCLASSIFIED_TYPE)
        self.assertIn("deviated from the traffic patterns MAD-GAN learned as normal", why)
        self.assertIn("no behaviour type is assigned", why)
        self.assertEqual(inc.describe()[0], "Repeated anomalous flows")

    def test_normal_flows_never_form_an_incident(self):
        agg, inc = feed([flow(100 + i, 1 + i, state="REJ", anomalous=False, cid=i + 1) for i in range(30)])
        self.assertIsNone(inc)
        self.assertEqual(agg.incidents, {})

    def test_classify_does_not_change_the_decision(self):
        agg, inc = feed([flow(100 + i * 0.1, 1 + i, state="REJ", dst_pkts=1, cid=i + 1) for i in range(30)])
        before = (inc.confirmed, inc.total_anomalous, dict(agg.stats))
        inc.classify()
        self.assertEqual(before, (inc.confirmed, inc.total_anomalous, dict(agg.stats)))


if __name__ == "__main__":
    unittest.main()
