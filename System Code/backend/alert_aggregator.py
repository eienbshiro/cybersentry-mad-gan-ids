"""
alert_aggregator.py - turns per-flow MAD-GAN decisions into deduplicated, evidence-based alerts.

Input: one decision per finished flow (the model's own decision against its trained threshold).
Only flows the model called anomalous enter an incident; normal flows never do.

  incident key   source IP, destination IP, protocol, and the kind of activity:
                   - probes (TCP refused/unanswered, UDP without reply): one incident per host pair,
                     whatever the port, so a scan across many ports stays one incident
                   - established sessions: one incident per destination service port
                   - ICMP: one incident per host pair
                 so unrelated activity between the same hosts is not merged (important on loopback,
                 where every flow is 127.0.0.1 -> 127.0.0.1)
  window         anomalous flows older than window_s are dropped from the incident's evidence
  confirmation   >= min_flows anomalous flows within the window, or one anomalous flow that
                 moved >= volume_bytes (a single large transfer is itself repeated evidence)
  deduplication  one alert per incident; later anomalous flows update it (counted as
                 "duplicates suppressed"); after window_s of silence the incident closes

The alert's name, cause and suggested action describe what was OBSERVED (ports touched,
refused/unanswered attempts, volume, frequency). The model is binary; these texts never claim
an attack family the system cannot know.
"""
import itertools
import time
from collections import deque
from dataclasses import dataclass, field

from alert_text import MODEL_SCOPE_NOTE, UNCLASSIFIED_TYPE  # display wording, shared with the UIs

_ids = itertools.count(1)


@dataclass
class FlowDecision:
    """One scored flow (what the inference worker produces)."""
    t_decided: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: int
    conn_state: str
    end_reason: str
    src_pkts: int
    dst_pkts: int
    total_bytes: float
    duration: float
    anomaly_score: float
    reconstruction_error: float
    dr_score: float
    threshold: float
    model_anomaly: bool
    conn_id: int = 0          # segments of one long connection share this (flow_tracker active timeout)
    segment: int = 0


PROBE_STATES = ("REJ", "S0", "RSTOS0")


def incident_key(d):
    if d.proto == 1:
        return (d.src_ip, d.dst_ip, 1, "icmp")
    if (d.proto == 6 and d.conn_state in PROBE_STATES) or (d.proto == 17 and d.dst_pkts == 0):
        return (d.src_ip, d.dst_ip, d.proto, "probe")
    return (d.src_ip, d.dst_ip, d.proto, d.dst_port)


@dataclass
class Incident:
    id: int
    src_ip: str
    dst_ip: str
    proto: int
    first: float
    last: float
    key: tuple = ()
    flows: deque = field(default_factory=deque)
    total_anomalous: int = 0
    confirmed: bool = False
    confirmed_at: float = 0.0
    duplicates_suppressed: int = 0
    alert: dict = None            # the delivered alert record, kept up to date as evidence grows
    conn_ids: set = field(default_factory=set)

    def connections_in_window(self):
        """Distinct connections (not segments) among the anomalous flows in the window."""
        return len({(f.conn_id or id(f)) for f in self.flows})

    # ----------------------------------------------------------- evidence
    def evidence(self):
        fl = list(self.flows)
        ports = sorted({f.dst_port for f in fl})
        segments = len(fl)
        fl_conn = {}
        for f in fl:                       # one entry per connection: its latest segment
            fl_conn[f.conn_id or id(f)] = f
        fl = list(fl_conn.values())
        refused = sum(1 for f in fl if f.conn_state == "REJ")
        unanswered = sum(1 for f in fl if f.conn_state in ("S0",) or (f.dst_pkts == 0 and f.proto != 1))
        volume = sum(f.total_bytes for f in self.flows)        # bytes over all segments
        span = max(self.last - self.first, 1e-6)
        return {
            "anomalous_flows": len(fl), "segments": segments,
            "distinct_dst_ports": len(ports), "ports": ports[:12],
            "refused": refused, "unanswered": unanswered, "bytes": volume,
            "flows_per_min": len(fl) / span * 60 if len(fl) > 1 else None,
            "max_score": max(f.anomaly_score for f in fl), "max_dr": max(f.dr_score for f in fl),
            "threshold": fl[-1].threshold,
        }

    @staticmethod
    def pattern(e):
        """Which observed behaviour the evidence shows (None: no specific behaviour).
        One rule set for both describe() and classify(), so the name and the type always agree."""
        n = e["anomalous_flows"]
        if e["distinct_dst_ports"] >= 10 and (e["refused"] + e["unanswered"]) >= 0.6 * n:
            return "port_spread"
        if e["refused"] >= 3 and e["refused"] >= 0.6 * n:
            return "refused"
        if e["unanswered"] >= 3 and e["unanswered"] >= 0.6 * n:
            return "unanswered"
        if n == 1 and e["bytes"] >= 1_000_000:
            return "volume"
        if e["flows_per_min"] and e["flows_per_min"] >= 30 and e["distinct_dst_ports"] <= 3:
            return "rate"
        return None

    def classify(self):
        """(anomaly_type, explanation): the observable behaviour and why it is considered anomalous,
        from the same evidence and rules as describe(). Display text only; the alert decision is made
        elsewhere and is not affected."""
        e = self.evidence()
        n, src, dst = e["anomalous_flows"], self.src_ip, self.dst_ip
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(self.proto, f"IP proto {self.proto}")
        ports = ", ".join(str(p) for p in e["ports"]) + ("..." if e["distinct_dst_ports"] > 12 else "")
        span = self.last - self.first
        within = f" within {span:.0f} s" if n > 1 and span >= 1 else ""
        p = self.pattern(e)
        if p == "port_spread":
            return ("Suspicious Port Activity",
                    f"{n} {proto} connection attempts from {src} reached {e['distinct_dst_ports']} different ports "
                    f"on {dst}{within}; {e['refused']} were refused and {e['unanswered']} got no reply. Many short, "
                    f"failed attempts across many ports is the pattern port scanning produces. {MODEL_SCOPE_NOTE}")
        if p in ("refused", "unanswered"):
            failed = (f"{e['refused']} were refused by {dst}" if p == "refused"
                      else f"{e['unanswered']} got no reply from {dst}")
            return ("Repeated Connection Attempts",
                    f"{n} {proto} connection attempts from {src} to port(s) {ports}{within}; {failed}. Repeated "
                    f"failed attempts to the same service are uncommon in normal traffic. {MODEL_SCOPE_NOTE}")
        if p == "volume":
            return ("Unusual Traffic Volume",
                    f"One {proto} connection from {src} to {dst} port {ports} transferred "
                    f"{e['bytes'] / 1_048_576:.1f} MB, a volume the model scored as outside its learned normal "
                    f"traffic. {MODEL_SCOPE_NOTE}")
        if p == "rate":
            return ("High Connection Rate",
                    f"About {e['flows_per_min']:.0f} {proto} connections per minute from {src} to {dst} port(s) "
                    f"{ports}{within}, each scored as deviating from learned normal traffic. {MODEL_SCOPE_NOTE}")
        return (UNCLASSIFIED_TYPE,
                f"{n} {proto} connection(s) from {src} to {dst} port(s) {ports}{within} deviated from the traffic "
                f"patterns MAD-GAN learned as normal (anomaly score above the trained threshold). No specific "
                f"behaviour (many ports, refused or unanswered attempts, large volume or high connection rate) "
                f"was dominant, so no behaviour type is assigned.")

    def describe(self):
        """(anomaly_name, cause, suggested_action) from observed evidence only.
        The cause starts with one short evidence sentence (shown in compact tables), followed by the
        model detail sentence."""
        e = self.evidence()
        n, src, dst = e["anomalous_flows"], self.src_ip, self.dst_ip
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(self.proto, f"IP proto {self.proto}")
        ports = ", ".join(str(p) for p in e["ports"]) + ("..." if e["distinct_dst_ports"] > 12 else "")
        model = (f"MAD-GAN scored {n} {proto} flow(s) from {src} to {dst} above the trained threshold "
                 f"(max anomaly score {e['max_score']:.3f} > {e['threshold']:.3f}; max DR-Score {e['max_dr']:.2f}).")
        p = self.pattern(e)
        if p == "port_spread":
            return ("Anomalous connections to many ports",
                    f"{e['refused']} refused and {e['unanswered']} unanswered attempts across "
                    f"{e['distinct_dst_ports']} ports (scan-like pattern). {model}",
                    f"Review which ports on {dst} were probed ({ports}) and investigate the source {src}; "
                    f"if it is not an authorized scanner, block or rate-limit it.")
        if p == "refused":
            return ("Repeated refused connections",
                    f"{e['refused']} attempts refused by {dst} on port(s) {ports}. {model}",
                    f"Investigate why {src} keeps connecting to closed service(s) {ports} on {dst} "
                    f"(misconfiguration, callback or probing); identify the process on {src}.")
        if p == "unanswered":
            return ("Repeated unanswered connection attempts",
                    f"{e['unanswered']} attempts got no reply on port(s) {ports}. {model}",
                    f"Check whether {dst} is reachable and expected to serve {ports}; investigate the source {src} "
                    f"and the frequency of its attempts.")
        if p == "volume":
            mb = e["bytes"] / 1_048_576
            return ("Anomalous high-volume transfer",
                    f"One flow moved {mb:.1f} MB on port {ports}. {model}",
                    f"Confirm whether the {mb:.1f} MB transfer between {src} and {dst} (port {ports}) is expected; "
                    f"identify the process responsible and the destination's role.")
        if p == "rate":
            return ("High-frequency anomalous connections",
                    f"About {e['flows_per_min']:.0f} connections per minute to port(s) {ports}. {model}",
                    f"Investigate the connection frequency from {src} to {dst}:{ports}; check the service's logs "
                    f"for repeated requests or failed logins and rate-limit the source if unexpected.")
        return ("Repeated anomalous flows",
                f"{n} anomalous flow(s) on port(s) {ports}. {model}",
                f"Inspect the traffic between {src} and {dst} (port(s) {ports}) and review the associated "
                f"session before taking containment action.")


class AlertAggregator:
    def __init__(self, window_s=60.0, min_flows=3, volume_bytes=1_000_000, max_incidents=5000):
        self.window_s, self.min_flows, self.volume_bytes = window_s, min_flows, volume_bytes
        self.max_incidents = max_incidents
        self.incidents = {}
        self.stats = {"anomalous_flows": 0, "normal_flows": 0, "incidents_opened": 0, "alerts_confirmed": 0,
                      "duplicates_suppressed": 0, "pending_below_min_flows": 0}

    def add(self, d, now=None):
        """Returns (incident or None, newly_confirmed: bool)."""
        now = d.t_decided if now is None else now
        if not d.model_anomaly:
            self.stats["normal_flows"] += 1
            return None, False
        self.stats["anomalous_flows"] += 1
        key = incident_key(d)
        inc = self.incidents.get(key)
        if inc is not None and now - inc.last > self.window_s:
            del self.incidents[key]                      # silent for a whole window: closed
            inc = None
        if inc is None:
            if len(self.incidents) >= self.max_incidents:
                oldest = min(self.incidents.values(), key=lambda i: i.last)
                del self.incidents[oldest.key]
            inc = Incident(next(_ids), d.src_ip, d.dst_ip, d.proto, now, now, key)
            self.incidents[key] = inc
            self.stats["incidents_opened"] += 1
        inc.flows.append(d)
        cid = d.conn_id or id(d)
        if cid not in inc.conn_ids:               # count connections, not segments of one connection
            inc.conn_ids.add(cid)
            inc.total_anomalous += 1
        inc.last = now
        while inc.flows and now - inc.flows[0].t_decided > self.window_s:
            inc.flows.popleft()
        if inc.confirmed:
            inc.duplicates_suppressed += 1
            self.stats["duplicates_suppressed"] += 1
            return inc, False
        if inc.connections_in_window() >= self.min_flows or d.total_bytes >= self.volume_bytes:
            inc.confirmed, inc.confirmed_at = True, now
            self.stats["alerts_confirmed"] += 1
            return inc, True
        self.stats["pending_below_min_flows"] += 1
        return inc, False

    def expire(self, now=None):
        now = time.time() if now is None else now
        for key, inc in list(self.incidents.items()):
            if now - inc.last > self.window_s:
                del self.incidents[key]
