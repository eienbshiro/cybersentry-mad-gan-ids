"""
flow_tracker.py - flow lifecycle management for live monitoring (redesigned pipeline).

The deployed MAD-GAN was trained on TON_IoT records, which are *finished* Zeek connections
(one row per connection, including 1-packet probes). The original live pipeline scored flows
while still in progress, on every packet from the 5th one. This tracker instead builds
connection records and hands each one over exactly once, when it is finished:

  TCP   RST seen                         -> finished at once ("rst")
        FIN seen from both sides         -> finished after a short grace period ("fin")
        no packets for tcp_idle seconds  -> finished ("idle")  e.g. unanswered SYN (S0)
        a new SYN on a closed 5-tuple    -> the old record is finished, a new one starts
  UDP   no packets for udp_idle seconds  -> finished ("idle")
  ICMP  keyed by echo identifier (echo request/reply) or by type/code (errors);
        no packets for icmp_idle seconds -> finished ("idle")
  any   active longer than active_timeout -> the record so far is finished ("active-timeout") and
        a continuation record (same conn_id, segment + 1, same originator/responder) takes over,
        so a long download is reported every active_timeout seconds instead of only when it ends.
        Each segment's features describe that segment only. Consumers that count connections
        (the alert aggregator) count distinct conn_id values, so one long connection never looks
        like several.

Features are computed exactly like the training preprocessing (same 18 fields as
live_sniffer_ids.FlowState.to_feature_dict / model config.json). No TensorFlow import here.
"""
import threading
import time
from dataclasses import dataclass, field

FEATURE_NAMES = [
    "src_port", "dst_port", "proto", "duration",
    "src_bytes", "dst_bytes", "src_pkts", "src_ip_bytes",
    "dst_pkts", "dst_ip_bytes", "total_bytes", "total_pkts",
    "byte_rate", "pkt_rate", "avg_src_pkt_size", "avg_dst_pkt_size",
    "src_dst_byte_ratio", "src_dst_pkt_ratio",
]
TRAINING_PROTO_CODES = {6: 6.0, 17: 17.0, 1: 1.0}   # training: tcp=6, udp=17, icmp=1, other 0
SERVER_PORT_LIMIT = 1024

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10


@dataclass
class PacketInfo:
    ts: float
    src: str
    dst: str
    proto: int
    sport: int
    dport: int
    ip_len: int
    payload_len: int
    tcp_flags: int = 0
    icmp_type: int = -1
    icmp_code: int = -1
    icmp_id: int = -1


def l4_payload_length(ip_len, ihl_bytes, proto, tcp_data_offset_bytes=0, udp_len=None):
    """Same rule as live_sniffer_ids.l4_payload_length, from header fields."""
    ip_payload = max(ip_len - ihl_bytes, 0)
    if proto == 6:
        return max(ip_payload - tcp_data_offset_bytes, 0)
    if proto == 17:
        length = ip_payload if udp_len is None else min(udp_len, ip_payload)
        return max(length - 8, 0)
    if proto == 1:
        return max(ip_payload - 8, 0)
    return ip_payload


def parse_scapy(pkt):
    """scapy packet -> PacketInfo (None if not IPv4)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    if not pkt.haslayer(IP):
        return None
    ip = pkt[IP]
    ihl = int(ip.ihl or 5) * 4
    ip_len = int(ip.len or 0)
    proto = int(ip.proto)
    sport = dport = 0
    flags = 0
    itype = icode = iid = -1
    if proto == 6 and pkt.haslayer(TCP):
        t = pkt[TCP]
        sport, dport, flags = int(t.sport), int(t.dport), int(t.flags)
        payload = l4_payload_length(ip_len, ihl, 6, int(t.dataofs or 5) * 4)
    elif proto == 17 and pkt.haslayer(UDP):
        u = pkt[UDP]
        sport, dport = int(u.sport), int(u.dport)
        payload = l4_payload_length(ip_len, ihl, 17, udp_len=int(u.len) if u.len else None)
    elif proto == 1 and pkt.haslayer(ICMP):
        ic = pkt[ICMP]
        itype, icode = int(ic.type), int(ic.code)
        iid = int(getattr(ic, "id", 0) or 0) if itype in (0, 8) else -1
        payload = l4_payload_length(ip_len, ihl, 1)
    else:
        payload = l4_payload_length(ip_len, ihl, proto)
    try:
        ts = float(pkt.time)
    except (TypeError, ValueError):
        ts = time.time()
    return PacketInfo(ts, ip.src, ip.dst, proto, sport, dport, ip_len, payload, flags, itype, icode, iid)


def sender_is_responder(proto, sport, dport, tcp_flags):
    """Same rule as live_sniffer_ids.sender_is_responder (who is the originator of a new flow)."""
    if proto == 6 and tcp_flags is not None:
        if tcp_flags & TCP_SYN and not tcp_flags & TCP_ACK:
            return False
        if tcp_flags & TCP_SYN and tcp_flags & TCP_ACK:
            return True
    if proto in (6, 17) and sport and dport:
        return sport < SERVER_PORT_LIMIT <= dport
    return False


def flow_key(p):
    """Protocol-aware, direction-independent key. ICMP echo flows are separated by identifier,
    ICMP errors by type/code, so unrelated ICMP no longer collapses into one flow."""
    a, b = sorted([(p.src, p.sport), (p.dst, p.dport)])
    if p.proto == 1:
        sub = ("echo", p.icmp_id) if p.icmp_type in (0, 8) else ("icmp", p.icmp_type, p.icmp_code)
        return (a[0], b[0], 1, sub)
    return (a, b, p.proto)


@dataclass
class Flow:
    key: tuple
    proto: int
    orig_ip: str
    orig_port: int
    resp_ip: str
    resp_port: int
    start: float
    last: float
    feature_ports: tuple = None
    src_pkts: int = 0
    dst_pkts: int = 0
    src_bytes: int = 0
    dst_bytes: int = 0
    src_ip_bytes: int = 0
    dst_ip_bytes: int = 0
    syn: bool = False
    synack: bool = False
    fin_orig: bool = False
    fin_resp: bool = False
    rst: bool = False
    fin_time: float = 0.0
    end_reason: str = ""
    segment: int = 0          # >0 when a long connection was split by the active timeout
    conn_id: int = 0          # shared by all segments of one connection
    created_wall: float = field(default_factory=time.time)

    @property
    def total_packets(self):
        return self.src_pkts + self.dst_pkts

    def add(self, p):
        if p.proto == 1:
            if p.icmp_type in (8, 13, 15, 17):        # requests come from the originator
                from_orig = True
            elif p.icmp_type in (0, 14, 16, 18):      # replies come from the responder
                from_orig = False
            else:                                     # errors: one-directional
                from_orig = p.src == self.orig_ip
        else:
            from_orig = p.src == self.orig_ip and p.sport == self.orig_port
        if from_orig:
            self.src_pkts += 1
            self.src_bytes += p.payload_len
            self.src_ip_bytes += p.ip_len
        else:
            self.dst_pkts += 1
            self.dst_bytes += p.payload_len
            self.dst_ip_bytes += p.ip_len
        if p.proto == 6:
            f = p.tcp_flags
            if f & TCP_SYN and not f & TCP_ACK:
                self.syn = True
            if f & TCP_SYN and f & TCP_ACK:
                self.synack = True
            if f & TCP_RST:
                self.rst = True
            if f & TCP_FIN:
                if from_orig:
                    self.fin_orig = True
                else:
                    self.fin_resp = True
                self.fin_time = p.ts
        self.last = max(self.last, p.ts)

    def conn_state(self):
        """Approximate Zeek conn_state, for reporting only (not a model feature)."""
        if self.proto != 6:
            return "SF" if self.src_pkts and self.dst_pkts else ("S0" if self.src_pkts else "OTH")
        if self.rst and self.syn and not self.synack:
            return "REJ"
        if self.syn and not self.synack and not self.dst_pkts:
            return "S0"
        if self.fin_orig and self.fin_resp:
            return "SF"
        if self.rst:
            return "RSTO" if self.synack else "RSTOS0"
        return "S1" if self.synack else "OTH"

    def features(self):
        eps = 1e-6
        duration = max(self.last - self.start, 0.0)
        total_bytes = self.src_bytes + self.dst_bytes
        total_pkts = self.src_pkts + self.dst_pkts
        sp, dp = self.feature_ports or (self.orig_port, self.resp_port)
        return {
            "src_port": float(sp), "dst_port": float(dp),
            "proto": TRAINING_PROTO_CODES.get(self.proto, 0.0),
            "duration": float(duration),
            "src_bytes": float(self.src_bytes), "dst_bytes": float(self.dst_bytes),
            "src_pkts": float(self.src_pkts), "src_ip_bytes": float(self.src_ip_bytes),
            "dst_pkts": float(self.dst_pkts), "dst_ip_bytes": float(self.dst_ip_bytes),
            "total_bytes": float(total_bytes), "total_pkts": float(total_pkts),
            "byte_rate": float(total_bytes / (duration + eps)),
            "pkt_rate": float(total_pkts / (duration + eps)),
            "avg_src_pkt_size": float(self.src_bytes / (self.src_pkts + eps)),
            "avg_dst_pkt_size": float(self.dst_bytes / (self.dst_pkts + eps)),
            "src_dst_byte_ratio": float(self.src_bytes / (self.dst_bytes + 1.0)),
            "src_dst_pkt_ratio": float(self.src_pkts / (self.dst_pkts + 1.0)),
        }

    def vector(self):
        f = self.features()
        return [f[n] for n in FEATURE_NAMES]


class FlowTracker:
    """Thread-safe flow table. update() and sweep() return finished Flow objects."""

    def __init__(self, tcp_idle=10.0, udp_idle=10.0, icmp_idle=5.0, fin_grace=1.0,
                 active_timeout=120.0, max_flows=50000):
        self.tcp_idle, self.udp_idle, self.icmp_idle = tcp_idle, udp_idle, icmp_idle
        self.fin_grace, self.active_timeout, self.max_flows = fin_grace, active_timeout, max_flows
        self.flows = {}
        self._next_conn = 0
        self.lock = threading.Lock()
        self.stats = {"packets": 0, "flows_created": 0, "finished_rst": 0, "finished_fin": 0,
                      "finished_idle": 0, "finished_active_timeout": 0, "finished_reused": 0,
                      "finished_flush": 0, "evicted_table_full": 0}

    def _new(self, p, key):
        if sender_is_responder(p.proto, p.sport, p.dport, p.tcp_flags if p.proto == 6 else None):
            f = Flow(key, p.proto, p.dst, p.dport, p.src, p.sport, p.ts, p.ts)
        else:
            f = Flow(key, p.proto, p.src, p.sport, p.dst, p.dport, p.ts, p.ts)
        if p.proto == 1:   # Zeek reports ICMP type/code as the ports
            f.feature_ports = (float(p.icmp_type), float(p.icmp_code))
        self._next_conn += 1
        f.conn_id = self._next_conn
        self.stats["flows_created"] += 1
        return f

    @staticmethod
    def _continuation(f):
        """Next segment of a long connection: same endpoints, direction and conn_id; counters restart."""
        g = Flow(f.key, f.proto, f.orig_ip, f.orig_port, f.resp_ip, f.resp_port, f.last, f.last,
                 feature_ports=f.feature_ports, syn=f.syn, synack=f.synack,
                 fin_orig=f.fin_orig, fin_resp=f.fin_resp, fin_time=f.fin_time)
        g.segment, g.conn_id = f.segment + 1, f.conn_id
        return g

    def _finish(self, f, reason, out):
        f.end_reason = reason
        self.stats["finished_" + reason.replace("-", "_")] += 1
        out.append(f)

    def update(self, p):
        out = []
        key = flow_key(p)
        with self.lock:
            self.stats["packets"] += 1
            f = self.flows.get(key)
            if f is not None and p.proto == 6 and p.tcp_flags & TCP_SYN and not p.tcp_flags & TCP_ACK \
                    and (f.rst or (f.fin_orig and f.fin_resp)):
                del self.flows[key]                       # port reuse after a close: new connection
                self._finish(f, "reused", out)
                f = None
            if f is None:
                if len(self.flows) >= self.max_flows:     # bounded table: oldest flow is finished, not lost
                    oldest = min(self.flows.values(), key=lambda x: x.last)
                    del self.flows[oldest.key]
                    self.stats["evicted_table_full"] += 1
                    self._finish(oldest, "idle", out)
                f = self._new(p, key)
                self.flows[key] = f
            f.add(p)
            if f.rst:
                del self.flows[key]
                self._finish(f, "rst", out)
            elif f.last - f.start >= self.active_timeout:
                self.flows[key] = self._continuation(f)   # the connection continues in a new segment
                self._finish(f, "active-timeout", out)
        return out

    def sweep(self, now=None):
        now = time.time() if now is None else now
        out = []
        with self.lock:
            for key, f in list(self.flows.items()):
                idle = {6: self.tcp_idle, 17: self.udp_idle, 1: self.icmp_idle}.get(f.proto, self.udp_idle)
                if f.fin_orig and f.fin_resp and now - f.fin_time >= self.fin_grace:
                    del self.flows[key]
                    self._finish(f, "fin", out)
                elif now - f.last >= idle:
                    del self.flows[key]
                    self._finish(f, "idle", out)
        return out

    def flush(self):
        with self.lock:
            out = []
            for key, f in list(self.flows.items()):
                del self.flows[key]
                self._finish(f, "flush", out)
            return out

    def active_count(self):
        with self.lock:
            return len(self.flows)
