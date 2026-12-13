import time
import numpy as np
import sys
import os
import threading

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from frontend.live_detector import MADGANLiveDetector
except ImportError:
    from live_detector import MADGANLiveDetector

try:
    from backend.data_manager import data_store
except ImportError:
    try:
        from data_manager import data_store
    except ImportError:
        # Compatibility fallback for older project layouts.
        from backend.log_store import data_store

from collections import defaultdict, deque

FEATURE_NAMES = [
    "src_port", "dst_port", "proto", "duration",
    "src_bytes", "dst_bytes", "src_pkts", "src_ip_bytes",
    "dst_pkts", "dst_ip_bytes", "total_bytes", "total_pkts",
    "byte_rate", "pkt_rate", "avg_src_pkt_size", "avg_dst_pkt_size",
    "src_dst_byte_ratio", "src_dst_pkt_ratio",
]

# Training (mad_gan_prototype_ver5.py, preprocess) maps proto with
# {'tcp': 6, 'udp': 17, 'icmp': 1} and everything else to 0.
TRAINING_PROTO_CODES = {6: 6.0, 17: 17.0, 1: 1.0}

# Ports below this are treated as the server side when a flow is first
# seen mid-conversation (approximation of Zeek's likely-server-port rule).
SERVER_PORT_LIMIT = 1024


def training_proto_code(ip_proto):
    """IP protocol number -> the proto value the model was trained on."""
    return TRAINING_PROTO_CODES.get(int(ip_proto), 0.0)


def l4_payload_length(ip_layer):
    """
    Application payload bytes in this packet, computed from the IP/TCP/UDP
    length fields the way Zeek counts orig_bytes/resp_bytes.

    Scapy's Raw layer is NOT used: scapy dissects DNS, NTP, DHCP, ... into
    their own layers, so those packets have no Raw layer and were counted
    as 0 bytes even though they carried data.
    """
    ip_header = int(ip_layer.ihl or 5) * 4
    ip_payload = max(int(ip_layer.len or 0) - ip_header, 0)

    if ip_layer.haslayer(TCP):
        tcp_header = int(ip_layer[TCP].dataofs or 5) * 4
        return float(max(ip_payload - tcp_header, 0))
    if ip_layer.haslayer(UDP):
        udp_len = ip_layer[UDP].len
        if udp_len is None:
            udp_len = ip_payload
        return float(max(min(int(udp_len), ip_payload) - 8, 0))
    if ip_layer.haslayer(ICMP):
        return float(max(ip_payload - 8, 0))
    return 0.0


def sender_is_responder(proto, sport, dport, tcp_flags=None):
    """
    Decide whether the sender of the FIRST captured packet of a flow is the
    responder (server). Zeek decides originator/responder from the TCP
    handshake; a capture that starts mid-connection would otherwise label
    the server as 'src' and swap every src_/dst_ feature.
    """
    if proto == 6 and tcp_flags is not None:
        syn, ack = bool(tcp_flags & 0x02), bool(tcp_flags & 0x10)
        if syn and not ack:
            return False          # SYN: sender opened the connection
        if syn and ack:
            return True           # SYN-ACK: sender is the server
    if proto in (6, 17):
        return sport < SERVER_PORT_LIMIT <= dport
    return False


class SnifferController:
    """Thread-safe state manager for the packet sniffer."""
    def __init__(self):
        self.state = "OFF"  # Options: "ON", "PAUSED", "OFF"
        self.lock = threading.Lock()

    def set_state(self, new_state):
        with self.lock:
            self.state = new_state

    def get_state(self):
        with self.lock:
            return self.state


# Global controller instance accessed by GUI buttons
controller = SnifferController()


class FlowState:
    __slots__ = (
        "originator_ip", "originator_port",
        "responder_ip", "responder_port",
        "proto", "start_time", "last_time",
        "src_pkts", "dst_pkts",
        "src_bytes", "dst_bytes",
        "src_ip_bytes", "dst_ip_bytes",
        "feature_ports",
    )

    def __init__(self, src_ip, sport, dst_ip, dport, proto, timestamp):
        # The "originator" (== 'src' in the feature names) is fixed for
        # the flow's entire lifetime. ScapyFeatureExtractor picks it with
        # sender_is_responder(), so a capture that starts mid-connection
        # still treats the client as 'src'.
        self.originator_ip = src_ip
        self.originator_port = sport
        self.responder_ip = dst_ip
        self.responder_port = dport
        self.proto = proto
        self.start_time = timestamp
        self.last_time = timestamp

        self.src_pkts = 0
        self.dst_pkts = 0
        self.src_bytes = 0.0
        self.dst_bytes = 0.0
        self.src_ip_bytes = 0.0
        self.dst_ip_bytes = 0.0

        # (src_port, dst_port) override for the features only, e.g. the
        # ICMP (type, code) pair. None = use the transport ports.
        self.feature_ports = None

    def update(self, src_ip, sport, ip_len, payload_len, timestamp):
        from_originator = (src_ip == self.originator_ip and sport == self.originator_port)

        if from_originator:
            self.src_pkts += 1
            self.src_bytes += payload_len
            self.src_ip_bytes += ip_len
        else:
            self.dst_pkts += 1
            self.dst_bytes += payload_len
            self.dst_ip_bytes += ip_len

        self.last_time = timestamp

    @property
    def total_packets(self):
        return self.src_pkts + self.dst_pkts

    def to_feature_dict(self):
        eps = 1e-6
        duration = max(self.last_time - self.start_time, 0.0)

        total_bytes = self.src_bytes + self.dst_bytes
        total_pkts = self.src_pkts + self.dst_pkts

        src_port, dst_port = self.feature_ports or (self.originator_port, self.responder_port)

        return {
            "src_port": float(src_port),
            "dst_port": float(dst_port),
            "proto": training_proto_code(self.proto),
            "duration": float(duration),
            "src_bytes": float(self.src_bytes),
            "dst_bytes": float(self.dst_bytes),
            "src_pkts": float(self.src_pkts),
            "src_ip_bytes": float(self.src_ip_bytes),
            "dst_pkts": float(self.dst_pkts),
            "dst_ip_bytes": float(self.dst_ip_bytes),
            "total_bytes": float(total_bytes),
            "total_pkts": float(total_pkts),
            "byte_rate": float(total_bytes / (duration + eps)),
            "pkt_rate": float(total_pkts / (duration + eps)),
            "avg_src_pkt_size": float(self.src_bytes / (self.src_pkts + eps)),
            "avg_dst_pkt_size": float(self.dst_bytes / (self.dst_pkts + eps)),
            "src_dst_byte_ratio": float(self.src_bytes / (self.dst_bytes + 1.0)),
            "src_dst_pkt_ratio": float(self.src_pkts / (self.dst_pkts + 1.0)),
        }


class ScapyFeatureExtractor:
    def __init__(self, max_flows=20000, flow_ttl_seconds=300):
        self.flows = {}
        self.max_flows = max_flows
        self.flow_ttl_seconds = flow_ttl_seconds

    def _evict_stale_flows(self, now):
        if len(self.flows) <= self.max_flows:
            return
        stale_keys = [
            key for key, state in self.flows.items()
            if now - state.last_time > self.flow_ttl_seconds
        ]
        for key in stale_keys:
            del self.flows[key]

    @staticmethod
    def _canonical_flow_key(src_ip, sport, dst_ip, dport, proto):
        # Direction-independent: A->B and B->A packets produce the same
        # key, so both sides of a conversation update the same FlowState.
        endpoints = sorted([(src_ip, sport), (dst_ip, dport)])
        return (endpoints[0], endpoints[1], proto)

    def process_packet(self, packet):
        """
        Update flow state for this packet and return
        (flow_key, flow_state, is_new_flow, feature_dict).
        Returns None if the packet has no IP layer.
        """
        if not packet.haslayer(IP):
            return None

        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto
        ip_len = float(ip_layer.len)

        sport, dport = 0, 0
        payload_len = 0.0

        tcp_flags = None
        icmp_ports = None

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            sport, dport = tcp.sport, tcp.dport
            tcp_flags = int(tcp.flags)
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            sport, dport = udp.sport, udp.dport
        elif packet.haslayer(ICMP):
            # Flows are keyed with ports 0 so an echo request and its reply
            # share one flow, but Zeek (and so TON_IoT) reports the ICMP
            # type as src_port and the code as dst_port.
            sport, dport = 0, 0
            icmp_ports = (float(packet[ICMP].type), float(packet[ICMP].code))

        payload_len = l4_payload_length(ip_layer)

        try:
            timestamp = float(packet.time)
        except (AttributeError, TypeError, ValueError):
            timestamp = time.time()

        flow_key = self._canonical_flow_key(src_ip, sport, dst_ip, dport, proto)

        is_new_flow = flow_key not in self.flows
        if is_new_flow:
            self._evict_stale_flows(timestamp)
            if sender_is_responder(proto, sport, dport, tcp_flags):
                state = FlowState(dst_ip, dport, src_ip, sport, proto, timestamp)
            else:
                state = FlowState(src_ip, sport, dst_ip, dport, proto, timestamp)
            state.feature_ports = icmp_ports
            self.flows[flow_key] = state

        state = self.flows[flow_key]
        state.update(src_ip, sport, ip_len, payload_len, timestamp)

        feature_dict = state.to_feature_dict()
        return flow_key, state, is_new_flow, feature_dict

    @staticmethod
    def feature_dict_to_vector(feature_dict):
        return [feature_dict[name] for name in FEATURE_NAMES]


class LiveNetworkIDS:

    CALIBRATION_SAMPLES = 30
    BASELINE_PERCENTILE = 95.0
    THRESHOLD_MARGIN = 0.01

    FLOW_MIN_PACKETS = 5

    FLOW_WINDOW = 5
    FLOW_REQUIRED_ANOMALIES = 4

    def __init__(self, interface=None, ui_callback=None, model_dir=None):
        print("[*] Loading MAD-GAN Pipeline components...")
        self.detector = MADGANLiveDetector(model_dir=model_dir)
        self.extractor = ScapyFeatureExtractor()
        self.interface = interface
        self.ui_callback = ui_callback

        expected = list(getattr(self.detector.pipeline, "feature_names", []) or [])
        if expected and expected != FEATURE_NAMES:
            print(
                "[WARNING] Live extractor's FEATURE_NAMES does not match "
                "config.json's feature_names -- scores will be computed "
                "against the wrong columns.\n"
                f"  extractor: {FEATURE_NAMES}\n"
                f"  config:    {expected}"
            )

        self._calibration_scores = deque(maxlen=self.CALIBRATION_SAMPLES)
        self.live_threshold = None
        self._flow_votes = defaultdict(lambda: deque(maxlen=self.FLOW_WINDOW))

    def _apply_live_gate(self, flow_key, result):
        try:
            model_score = float(result.get("anomaly_score", 0.0))
        except (TypeError, ValueError):
            model_score = 0.0

        model_is_anomaly = bool(result.get("is_anomaly", False))
        result["model_is_anomaly"] = model_is_anomaly
        result["model_threshold"] = float(self.detector.pipeline.threshold)

        if self.live_threshold is None:
            self._calibration_scores.append(model_score)

            if len(self._calibration_scores) >= self.CALIBRATION_SAMPLES:
                baseline_cutoff = float(
                    np.percentile(
                        np.asarray(self._calibration_scores, dtype=float),
                        self.BASELINE_PERCENTILE
                    )
                )
                self.live_threshold = max(
                    float(self.detector.pipeline.threshold),
                    baseline_cutoff + self.THRESHOLD_MARGIN
                )

        if self.live_threshold is None:
            result["is_anomaly"] = False
            result["live_threshold"] = None
            result["live_decision"] = "CALIBRATING"
            result["decision_reason"] = (
                f"Collecting live baseline "
                f"({len(self._calibration_scores)}/{self.CALIBRATION_SAMPLES})"
            )
            return False

        score_anomaly = model_score > self.live_threshold

        votes = self._flow_votes[flow_key]
        votes.append(bool(score_anomaly))
        anomaly_votes = sum(votes)

        confirmed = (
            len(votes) >= self.FLOW_REQUIRED_ANOMALIES
            and anomaly_votes >= self.FLOW_REQUIRED_ANOMALIES
        )

        result["is_anomaly"] = bool(confirmed)
        result["live_threshold"] = float(self.live_threshold)
        result["live_decision"] = "ANOMALY" if confirmed else "NORMAL"
        result["decision_reason"] = (
            f"Confirmed same-flow evidence: {anomaly_votes}/{len(votes)}"
            if confirmed
            else f"Same-flow evidence: {anomaly_votes}/{len(votes)}"
        )

        return bool(confirmed)

    def packet_callback(self, packet):
        """Processes each captured packet through the pipeline in real time."""
        current_state = controller.get_state()

        if current_state == "PAUSED" or not packet.haslayer(IP):
            return

        try:
            processed = self.extractor.process_packet(packet)
            if processed is None:
                return
            flow_key, flow_state, is_new_flow, feature_dict = processed

            if flow_state.total_packets < self.FLOW_MIN_PACKETS:
                return

            raw_features = self.extractor.feature_dict_to_vector(feature_dict)
            raw_features = [
                float(v) if np.isfinite(float(v)) else 0.0
                for v in raw_features
            ]

            expected_count = len(FEATURE_NAMES)
            if len(raw_features) != expected_count:
                raise ValueError(
                    f"Live feature extractor returned {len(raw_features)} "
                    f"features; expected exactly {expected_count}."
                )

            result = self.detector.predict_single(raw_features)
            result["model_is_anomaly"] = bool(result.get("is_anomaly", False))

            live_is_anomaly = self._apply_live_gate(flow_key, result)
            result["is_anomaly"] = bool(live_is_anomaly)

            classification = "ANOMALY" if live_is_anomaly else "NORMAL"
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

            dr_score = result.get("dr_score", 0.0)
            try:
                dr_score = float(dr_score)
            except (TypeError, ValueError):
                dr_score = 0.0

            src_ip, src_port = flow_state.originator_ip, int(flow_state.originator_port)
            dst_ip, dst_port = flow_state.responder_ip, int(flow_state.responder_port)

            print(
                f"\n[IDS DEBUG] "
                f"{src_ip}:{src_port} <-> {dst_ip}:{dst_port} | "
                f"pkts(src/dst)={flow_state.src_pkts}/{flow_state.dst_pkts} | "
                f"AnomalyScore={float(result.get('anomaly_score', 0.0)):.4f} | "
                f"Threshold={float(result.get('model_threshold', 0.0)):.6f} | "
                f"Model={result.get('model_is_anomaly')} | "
                f"Live={result.get('is_anomaly')} | "
                f"LiveThreshold={result.get('live_threshold')} | "
                f"Reason={result.get('decision_reason')}"
            )

            data_store.add_packet_result(
                timestamp=timestamp,
                classification=classification,
                dr_score=dr_score,
                log_entry=(
                    f"Flow: {src_ip}:{src_port} <-> {dst_ip}:{dst_port} "
                    f"(Proto: {flow_state.proto}) | "
                    f"Model={'ANOMALY' if result.get('model_is_anomaly') else 'NORMAL'} | "
                    f"Live={classification}"
                )
            )

            if self.ui_callback:
                self.ui_callback({
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "proto": flow_state.proto,
                    "result": result
                })

            if result.get("live_decision") == "CALIBRATING":
                print(
                    f"[CALIBRATING] {src_ip} <-> {dst_ip} | "
                    f"DR-Score: {dr_score:.2f} | "
                    f"{result['decision_reason']}",
                    end="\r"
                )
            elif live_is_anomaly:
                print(
                    f"\n[ALERT - CONFIRMED INTRUSION] "
                    f"{src_ip}:{src_port} <-> {dst_ip}:{dst_port} | "
                    f"DR-Score: {dr_score:.2f} | "
                    f"Live threshold: {result.get('live_threshold', 0.0):.6f}"
                )
            else:
                print(
                    f"[OK] Normal Traffic: {src_ip} <-> {dst_ip} | "
                    f"DR-Score: {dr_score:.2f}",
                    end="\r"
                )
        except Exception as e:
            print(f"\n[!] Error processing packet: {e}")

    def stop_check(self, packet):
        return controller.get_state() == "OFF"

    def start_sniffing(self):
        controller.set_state("ON")
        print(f"[*] Starting live packet capture on interface: {self.interface or 'Default'}...")

        sniff(
            iface=self.interface,
            filter="ip",
            prn=self.packet_callback,
            stop_filter=self.stop_check,
            store=False
        )
        print("[*] Live Packet Capture Stopped.")


if __name__ == "__main__":
    INTERFACE_NAME = None
    ids = LiveNetworkIDS(interface=INTERFACE_NAME)
    ids.start_sniffing()