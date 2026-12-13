"""
Regression tests for live feature extraction (backend/live_sniffer_ids.py).

They check that live features are measured the way the TON_IoT training
records (Zeek conn.log) measure them. Packets are built with scapy and
re-parsed from raw bytes, so every length field is real.

Run:  .venv\\Scripts\\python.exe -m unittest discover -s "System Code/tests" -v
(from the inner CyberSentry folder). No network access, no model loading
beyond what importing live_sniffer_ids triggers.
"""
import json
import os
import sys
import unittest

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "backend", "frontend"):
    path = os.path.join(SYSTEM_CODE, sub)
    if path not in sys.path:
        sys.path.insert(0, path)

from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw  # noqa: E402

import live_sniffer_ids as L  # noqa: E402


def wire(pkt):
    """Serialize and re-dissect, like a captured packet."""
    return Ether(bytes(Ether() / pkt))


class PayloadLength(unittest.TestCase):

    def test_dns_payload_is_counted(self):
        query = DNS(rd=1, qd=DNSQR(qname="example.com"))
        pkt = wire(IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=53000, dport=53) / query)
        self.assertFalse(pkt.haslayer(Raw), "scapy dissects DNS, so there is no Raw layer")
        self.assertEqual(L.l4_payload_length(pkt[IP]), float(len(bytes(query))))

    def test_tcp_payload_with_options(self):
        data = b"x" * 300
        pkt = wire(IP() / TCP(sport=51000, dport=443, flags="PA",
                              options=[("MSS", 1460), ("NOP", None), ("NOP", None), ("SAckOK", b"")]) / Raw(data))
        self.assertEqual(L.l4_payload_length(pkt[IP]), 300.0)

    def test_ethernet_padding_not_counted(self):
        # A bare ACK is padded to the 60-byte Ethernet minimum.
        pkt = Ether(bytes(Ether() / IP() / TCP(flags="A")) + b"\x00" * 6)
        self.assertEqual(L.l4_payload_length(pkt[IP]), 0.0)

    def test_icmp_payload(self):
        pkt = wire(IP() / ICMP(type=8) / Raw(b"a" * 56))
        self.assertEqual(L.l4_payload_length(pkt[IP]), 56.0)


class ProtocolAndPorts(unittest.TestCase):

    def test_training_proto_codes(self):
        self.assertEqual(L.training_proto_code(6), 6.0)
        self.assertEqual(L.training_proto_code(17), 17.0)
        self.assertEqual(L.training_proto_code(1), 1.0)
        self.assertEqual(L.training_proto_code(2), 0.0)    # IGMP -> 0, as in training
        self.assertEqual(L.training_proto_code(47), 0.0)   # GRE  -> 0

    def test_other_protocol_feature_is_zero(self):
        ex = L.ScapyFeatureExtractor()
        pkt = wire(IP(src="10.0.0.2", dst="224.0.0.22", proto=2) / Raw(b"\x22" * 8))
        _, _, _, features = ex.process_packet(pkt)
        self.assertEqual(features["proto"], 0.0)

    def test_icmp_ports_are_type_and_code(self):
        ex = L.ScapyFeatureExtractor()
        req = wire(IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(type=8, code=0) / Raw(b"a" * 32))
        rep = wire(IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=0, code=0) / Raw(b"a" * 32))
        key1, _, _, f1 = ex.process_packet(req)
        key2, state, _, f2 = ex.process_packet(rep)
        self.assertEqual(key1, key2, "request and reply belong to one flow")
        self.assertEqual((f2["src_port"], f2["dst_port"]), (8.0, 0.0))
        self.assertEqual((state.src_pkts, state.dst_pkts), (1, 1))


class Direction(unittest.TestCase):

    def test_syn_sender_is_originator(self):
        ex = L.ScapyFeatureExtractor()
        _, state, _, _ = ex.process_packet(wire(IP(src="10.0.0.2", dst="1.1.1.1") / TCP(sport=51000, dport=443, flags="S")))
        self.assertEqual((state.originator_ip, state.originator_port), ("10.0.0.2", 51000))

    def test_capture_starting_at_syn_ack(self):
        ex = L.ScapyFeatureExtractor()
        _, state, _, f = ex.process_packet(wire(IP(src="1.1.1.1", dst="10.0.0.2") / TCP(sport=443, dport=51000, flags="SA")))
        self.assertEqual(state.originator_ip, "10.0.0.2")
        self.assertEqual(f["dst_port"], 443.0)
        self.assertEqual((state.src_pkts, state.dst_pkts), (0, 1))

    def test_mid_stream_server_packet_first(self):
        ex = L.ScapyFeatureExtractor()
        data = Raw(b"y" * 1000)
        _, state, _, _ = ex.process_packet(wire(IP(src="1.1.1.1", dst="10.0.0.2") / TCP(sport=443, dport=51000, flags="PA") / data))
        _, state, _, f = ex.process_packet(wire(IP(src="10.0.0.2", dst="1.1.1.1") / TCP(sport=51000, dport=443, flags="A")))
        self.assertEqual(state.originator_port, 51000)
        self.assertEqual(f["dst_bytes"], 1000.0)   # server -> client bytes are dst_bytes
        self.assertEqual(f["src_bytes"], 0.0)

    def test_udp_reply_seen_first(self):
        ex = L.ScapyFeatureExtractor()
        _, state, _, _ = ex.process_packet(wire(IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=53, dport=53000) / Raw(b"r" * 90)))
        self.assertEqual(state.originator_port, 53000)

    def test_two_ephemeral_ports_keep_first_sender(self):
        ex = L.ScapyFeatureExtractor()
        _, state, _, _ = ex.process_packet(wire(IP(src="10.0.0.2", dst="10.0.0.3") / UDP(sport=40000, dport=50000) / Raw(b"z")))
        self.assertEqual(state.originator_port, 40000)


class FeatureSchema(unittest.TestCase):

    def test_feature_order_matches_model_config(self):
        with open(os.path.join(SYSTEM_CODE, "model", "config.json"), encoding="utf-8") as f:
            names = json.load(f)["data_schema"]["feature_names"]
        self.assertEqual(L.FEATURE_NAMES, names)

    def test_engineered_features_match_training_formulas(self):
        ex = L.ScapyFeatureExtractor()
        a = wire(IP(src="10.0.0.2", dst="1.1.1.1") / TCP(sport=51000, dport=443, flags="S"))
        b = wire(IP(src="1.1.1.1", dst="10.0.0.2") / TCP(sport=443, dport=51000, flags="SA"))
        c = wire(IP(src="10.0.0.2", dst="1.1.1.1") / TCP(sport=51000, dport=443, flags="PA") / Raw(b"q" * 200))
        a.time, b.time, c.time = 100.0, 100.5, 101.0
        for p in (a, b, c):
            _, _, _, f = ex.process_packet(p)
        eps = 1e-6
        self.assertAlmostEqual(f["duration"], 1.0)
        self.assertEqual(f["src_bytes"], 200.0)
        self.assertEqual(f["total_pkts"], 3.0)
        self.assertAlmostEqual(f["byte_rate"], 200.0 / (1.0 + eps))
        self.assertAlmostEqual(f["avg_src_pkt_size"], 200.0 / (2 + eps))
        self.assertAlmostEqual(f["src_dst_byte_ratio"], 200.0 / (0 + 1.0))
        self.assertAlmostEqual(f["src_dst_pkt_ratio"], 2 / (1 + 1.0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
