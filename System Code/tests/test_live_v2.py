"""
Tests for the redesigned live pipeline: flow lifecycle (backend/flow_tracker.py), alert aggregation
(backend/alert_aggregator.py) and the engine (backend/live_engine.py) with a stand-in model, so the
pipeline logic is tested without TensorFlow. Real-model live runs: Live_simulation/validation/.
"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))

import alert_aggregator as A  # noqa: E402
import flow_tracker as F  # noqa: E402

SYN, ACK, FIN, RST, PSH = 0x02, 0x10, 0x01, 0x04, 0x08
C, S = "10.0.0.5", "10.0.0.9"


def tcp(ts, src, sport, dst, dport, flags, payload=0):
    return F.PacketInfo(ts, src, dst, 6, sport, dport, 40 + payload, payload, flags)


def udp(ts, src, sport, dst, dport, payload=20):
    return F.PacketInfo(ts, src, dst, 17, sport, dport, 28 + payload, payload)


def icmp(ts, src, dst, itype, iid):
    return F.PacketInfo(ts, src, dst, 1, 0, 0, 84, 56, 0, itype, 0, iid)


class FlowLifecycle(unittest.TestCase):

    def test_refused_connection_finishes_on_rst(self):
        t = F.FlowTracker()
        self.assertEqual(t.update(tcp(0.0, C, 50000, S, 23, SYN)), [])
        done = t.update(tcp(0.001, S, 23, C, 50000, RST | ACK))
        self.assertEqual(len(done), 1)
        f = done[0]
        self.assertEqual((f.end_reason, f.conn_state(), f.src_pkts, f.dst_pkts), ("rst", "REJ", 1, 1))
        self.assertEqual((f.orig_ip, f.orig_port, f.resp_port), (C, 50000, 23))
        self.assertEqual(t.active_count(), 0)

    def test_closed_connection_finishes_after_fin_grace(self):
        t = F.FlowTracker(fin_grace=1.0)
        for p in (tcp(0, C, 50001, S, 80, SYN), tcp(0.01, S, 80, C, 50001, SYN | ACK), tcp(0.02, C, 50001, S, 80, ACK),
                  tcp(0.03, C, 50001, S, 80, PSH | ACK, 120), tcp(0.04, S, 80, C, 50001, PSH | ACK, 900),
                  tcp(0.05, C, 50001, S, 80, FIN | ACK), tcp(0.06, S, 80, C, 50001, FIN | ACK)):
            self.assertEqual(t.update(p), [])
        self.assertEqual(t.sweep(now=0.5), [])               # grace not over yet
        done = t.sweep(now=1.2)
        self.assertEqual(len(done), 1)
        f = done[0]
        self.assertEqual((f.end_reason, f.conn_state()), ("fin", "SF"))
        feats = f.features()
        self.assertEqual((feats["src_bytes"], feats["dst_bytes"], feats["src_pkts"], feats["dst_pkts"]), (120, 900, 4, 3))
        self.assertEqual(feats["proto"], 6.0)
        self.assertEqual(len(f.vector()), 18)

    def test_unanswered_syn_and_udp_finish_on_idle(self):
        t = F.FlowTracker(tcp_idle=5, udp_idle=5)
        t.update(tcp(0.0, C, 50002, S, 445, SYN))
        t.update(udp(0.0, C, 53000, S, 53))
        self.assertEqual(t.sweep(now=4.0), [])
        done = sorted(t.sweep(now=5.1), key=lambda f: f.proto)
        self.assertEqual([(f.proto, f.end_reason, f.total_packets) for f in done], [(6, "idle", 1), (17, "idle", 1)])
        self.assertEqual(done[0].conn_state(), "S0")

    def test_icmp_flows_are_not_merged(self):
        t = F.FlowTracker(icmp_idle=1)
        for p in (icmp(0, C, S, 8, 1), icmp(0.01, S, C, 0, 1), icmp(0.5, C, S, 8, 2), icmp(0.51, S, C, 0, 2),
                  F.PacketInfo(0.6, S, C, 1, 0, 0, 56, 28, 0, 3, 3, -1)):          # port unreachable
            t.update(p)
        done = t.sweep(now=5)
        self.assertEqual(len(done), 3)
        echo = [f for f in done if f.key[3][0] == "echo"]
        self.assertEqual(sorted(f.total_packets for f in echo), [2, 2])
        self.assertTrue(all(f.src_pkts == 1 and f.dst_pkts == 1 for f in echo))   # request out, reply back

    def test_port_reuse_starts_a_new_connection(self):
        t = F.FlowTracker()
        t.update(tcp(0, C, 50003, S, 23, SYN))
        first = t.update(tcp(0.001, S, 23, C, 50003, RST | ACK))
        t.update(tcp(0.5, C, 50003, S, 23, SYN))                       # Windows SYN retry, same 5-tuple
        second = t.update(tcp(0.501, S, 23, C, 50003, RST | ACK))
        self.assertEqual((len(first), len(second)), (1, 1))
        self.assertNotEqual(first[0].conn_id, second[0].conn_id)

    def test_long_connection_segments_keep_direction_and_conn_id(self):
        t = F.FlowTracker(active_timeout=120, tcp_idle=30)
        t.update(tcp(0, C, 50004, S, 443, SYN))
        t.update(tcp(0.01, S, 443, C, 50004, SYN | ACK))
        segs = []
        ts = 0.02
        while ts < 250:
            segs += t.update(tcp(ts, S, 443, C, 50004, ACK, 1400))      # server -> client download
            ts += 1.0
        self.assertEqual(len(segs), 2)
        self.assertEqual([s.end_reason for s in segs], ["active-timeout", "active-timeout"])
        self.assertEqual([s.segment for s in segs], [0, 1])
        self.assertEqual(len({s.conn_id for s in segs}), 1)
        for s in segs:                                                   # client stays the originator
            self.assertEqual((s.orig_ip, s.orig_port, s.resp_port), (C, 50004, 443))
            self.assertGreater(s.dst_bytes, s.src_bytes)


def decision(i, anomalous=True, port=80, state="SF", conn_id=None, total_bytes=500, t=None, src=C, dst=S, proto=6,
             segment=0):
    return A.FlowDecision(t if t is not None else 1000.0 + i, src, 40000 + i, dst, port, proto, state, "fin",
                          5, 5 if state == "SF" else (1 if state == "REJ" else 0), total_bytes, 0.1,
                          0.05 if anomalous else -0.3, 0.2, 0.4, -0.12579, anomalous,
                          conn_id if conn_id is not None else 100 + i, segment)


class Aggregation(unittest.TestCase):

    def test_normal_flows_never_alert(self):
        agg = A.AlertAggregator(min_flows=3)
        for i in range(50):
            inc, new = agg.add(decision(i, anomalous=False))
            self.assertIsNone(inc)
            self.assertFalse(new)
        self.assertEqual(agg.stats["alerts_confirmed"], 0)

    def test_three_anomalous_connections_confirm_once(self):
        agg = A.AlertAggregator(min_flows=3)
        results = [agg.add(decision(i)) for i in range(10)]
        self.assertEqual([new for _, new in results].count(True), 1)
        self.assertTrue(results[2][1])                                   # confirmed on the 3rd connection
        self.assertEqual(agg.stats["duplicates_suppressed"], 7)

    def test_segments_of_one_connection_do_not_confirm(self):
        agg = A.AlertAggregator(min_flows=3, volume_bytes=10 ** 9)
        for seg in range(5):                                             # one long connection, 5 segments
            inc, new = agg.add(decision(seg, conn_id=7, segment=seg))
            self.assertFalse(new)
        self.assertEqual(inc.total_anomalous, 1)
        self.assertEqual(inc.evidence()["anomalous_flows"], 1)
        self.assertEqual(inc.evidence()["segments"], 5)

    def test_unrelated_activity_is_not_merged(self):
        agg = A.AlertAggregator(min_flows=3)
        web = agg.add(decision(1, port=80))[0]
        probe = agg.add(decision(2, port=23, state="REJ"))[0]
        other_host = agg.add(decision(3, port=80, dst="10.0.0.10"))[0]
        self.assertEqual(len({web.id, probe.id, other_host.id}), 3)
        scan = [agg.add(decision(10 + p, port=p, state="REJ"))[0] for p in range(1, 20)]
        self.assertEqual(len({i.id for i in scan}), 1)                   # a scan across ports stays one incident
        self.assertEqual(scan[0].id, probe.id)

    def test_window_expiry_opens_a_new_incident(self):
        agg = A.AlertAggregator(window_s=60, min_flows=1)
        a, _ = agg.add(decision(1, t=0.0))
        b, _ = agg.add(decision(2, t=200.0))
        self.assertNotEqual(a.id, b.id)

    def test_descriptions_follow_evidence_and_never_name_attack_families(self):
        agg = A.AlertAggregator(min_flows=3)
        inc = None
        for p in range(1, 15):
            inc, _ = agg.add(decision(p, port=p, state="REJ"))
        name, cause, action = inc.describe()
        self.assertEqual(name, "Anomalous connections to many ports")
        self.assertTrue(cause.split(". ")[0].startswith("14 refused"))
        self.assertIn("probed", action)
        agg2 = A.AlertAggregator(min_flows=1, volume_bytes=10 ** 6)
        inc2, new = agg2.add(decision(1, total_bytes=5 * 2 ** 20))
        self.assertTrue(new)
        self.assertEqual(inc2.describe()[0], "Anomalous high-volume transfer")
        for text in (name, cause, action) + inc2.describe():
            for family in ("ddos", "dos attack", "brute", "backdoor", "ransomware", "xss", "injection", "mitm"):
                self.assertNotIn(family, text.lower())


class FakePipeline:
    """Stand-in for the MAD-GAN pipeline: 'anomalous' when the flow touched port 23."""
    threshold = -0.12579

    def __init__(self):
        self.calls = 0

    def predict(self, vectors):
        self.calls += 1
        out = []
        for v in vectors:
            bad = v[1] == 23.0
            out.append({"anomaly_score": 0.05 if bad else -0.3, "reconstruction_error": 0.2,
                        "dr_score": 0.45 if bad else 0.1, "model_threshold": self.threshold,
                        "model_is_anomaly": bad, "is_anomaly": bad})
        return out


class Store:
    def __init__(self):
        self.logs, self.alerts, self.live_metrics = [], [], {}
        self.stats = {"normal": 0, "anomaly": 0}

    def add_packet_result(self, timestamp, classification, dr_score, log_entry):
        self.logs.insert(0, (timestamp, classification, dr_score, log_entry))
        self.stats["anomaly" if classification == "ANOMALY" else "normal"] += 1


class Engine(unittest.TestCase):

    def make(self, **settings):
        import live_engine as E
        det = mock.Mock()
        det.pipeline = FakePipeline()
        self.tmp = tempfile.TemporaryDirectory()
        with mock.patch.object(E, "_load_detector", return_value=det):
            ids = E.LiveNetworkIDSv2(interface="test", data_store=Store(), ui_callback=self.ui.append,
                                     settings=dict({"flow_log_dir": self.tmp.name, "batch_wait_s": 0.05}, **settings))
        return ids

    def setUp(self):
        self.ui = []

    def tearDown(self):
        self.tmp.cleanup()

    def feed(self, ids, infos):
        import queue
        for info in infos:
            ids.packet_q.put((info, time.time()))
        deadline = time.time() + 10
        while (not ids.packet_q.empty() or not ids.flow_q.empty() or getattr(ids, "_busy", False)) \
                and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(0.3)
        return queue

    def test_short_flows_are_scored_once_and_alerts_are_deduplicated(self):
        ids = self.make(alert_min_flows=3)
        now = time.time()
        pk = []
        for i in range(6):                                   # 6 refused connections to port 23
            pk += [tcp(now + i * 0.01, C, 51000 + i, S, 23, SYN), tcp(now + i * 0.01 + 0.001, S, 23, C, 51000 + i, RST | ACK)]
        self.feed(ids, pk)
        m = ids.metrics_snapshot()
        self.assertEqual(m["flows_scored"], 6)
        self.assertEqual(m["anomalous_decisions"], 6)
        self.assertEqual(m["alerts_confirmed"], 1)
        self.assertEqual(m["duplicate_alerts_suppressed"], 3)
        self.assertEqual(m["packets_dropped_queue_full"] + m["flows_dropped_queue_full"], 0)
        self.assertEqual(len(ids.data_store.alerts), 1)
        a = ids.data_store.alerts[0]
        self.assertEqual(a["anomaly_name"], "Repeated refused connections")
        self.assertAlmostEqual(a["dr_score"], 0.45)
        self.assertEqual(len(ids.data_store.logs), 6)                     # one row per flow decision
        confirmations = [u for u in self.ui if u["result"]["alert_confirmed"]]
        self.assertEqual(len(confirmations), 1)
        self.assertIn("suggested_action", confirmations[0]["result"])
        ids.shutdown()

    def test_normal_traffic_gives_no_alert_and_open_flows_are_finished_at_stop(self):
        ids = self.make()
        now = time.time()
        self.feed(ids, [udp(now, C, 53001, S, 53), udp(now + 0.01, S, 53, C, 53001)])
        self.assertEqual(ids.metrics_snapshot()["flows_scored"], 0)     # still open (idle timeout not reached)
        self.assertTrue(ids.finish_pending(timeout=10))
        m = ids.metrics_snapshot()
        self.assertEqual((m["flows_scored"], m["normal_decisions"], m["alerts_confirmed"]), (1, 1, 0))
        self.assertEqual(ids.data_store.alerts, [])
        ids.shutdown()

    def test_full_packet_queue_is_counted_not_silent(self):
        ids = self.make(packet_queue=1)
        ids._stop.set()                                      # workers stopped: the queue cannot drain
        time.sleep(0.4)
        fake_pkt = mock.Mock()
        with mock.patch.object(sys.modules["live_engine"], "parse_scapy", return_value=udp(0, C, 1, S, 2)):
            for _ in range(5):
                ids.packet_callback(fake_pkt)
        self.assertEqual(ids.metrics.c["packets_dropped_queue_full"], 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
