"""
live_validation.py - does CyberSentry's live pipeline see and score each simulation profile?

Runs with CyberSentry's venv (it imports CyberSentry; the simulator itself does not):
  .venv\\Scripts\\python.exe Live_simulation\\validation\\live_validation.py [--passes 1] [--only id ...]

CyberSentry code under test is unmodified (System Code/backend/live_sniffer_ids.py):
  Npcap loopback adapter -> scapy sniff -> ScapyFeatureExtractor (flows, 18 features)
  -> MAD-GAN pipeline (score vs trained threshold) -> live gate (30-event calibration,
  5-packet minimum, 4-of-5 vote) -> data_store rows (what the dashboards display)

Two measurements per profile, reported separately:

  LIVE (real time)  CyberSentry's LiveNetworkIDS sniffs the loopback adapter while the profile runs.
                    Recorded: whether its extractor has reached the profile's flows, how far behind
                    it is (it runs the model on every packet of a >= 5-packet flow, one at a time),
                    and how much other loopback traffic competes with the simulation.

  CAPTURED->CYBERSENTRY  An independent capture records every packet of the warm-up and the profile.
                    Those packets are fed, in capture order, to a fresh LiveNetworkIDS instance's own
                    packet_callback (same code, same model, same gate) without the real-time backlog.
                    This gives the extraction, scores, gate decisions and dashboard rows CyberSentry
                    produces for exactly this traffic.

  ANALYSIS          the same model applied once to each flow's final feature vector (what finished-flow
                    scoring would decide; NOT what CyberSentry does today).

Observation only: wrappers on the instances record events; no CyberSentry file, model, scaler,
threshold or decision is changed. Flows are matched to the simulator's ground-truth records by exact
5-tuple, so other programs' loopback traffic is excluded (and measured as background).
"""
import argparse
import datetime
import json
import math
import os
import socket
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIM_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(SIM_DIR)
SYSTEM_CODE = os.path.join(ROOT, "System Code")
for p in (SIM_DIR, SYSTEM_CODE, os.path.join(SYSTEM_CODE, "backend")):
    if p not in sys.path:
        sys.path.insert(0, p)
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

from scapy.all import AsyncSniffer, IP, TCP, UDP  # noqa: E402

from cybersentry_sim import engine as sim_engine, lab_server, profiles  # noqa: E402
import live_sniffer_ids as L  # noqa: E402  (CyberSentry)

IFACE = "Loopback Pseudo-Interface 1"
TARGET = "127.0.0.1"
PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1}

RUNS = [
    ("normal_web_browsing", {"requests": 10, "interval_s": 0.5}),
    ("normal_dns_lookups", {"queries": 20, "interval_s": 0.2}),
    ("normal_iot_telemetry", {"messages": 30, "interval_s": 0.1}),
    ("normal_file_transfer", {"downloads": 2, "size_kb": 128, "interval_s": 1}),
    ("normal_long_session", {"session_s": 8, "interval_s": 0.5}),
    ("normal_ping", {"echoes": 4, "interval_s": 0.5}),
    ("tcp_port_scan", {"port_start": 1, "port_end": 60, "concurrency": 4, "rate_per_s": 30, "timeout_s": 0.5}),
    ("udp_port_probe", {"port_start": 20, "port_end": 60, "rate_per_s": 30}),
    ("dos_refused_flood", {"attempts": 60, "ports": 20, "concurrency": 5, "rate_per_s": 30}),
    ("backdoor_callback", {"attempts": 20, "interval_s": 0.2}),
    ("password_guessing", {"attempts": 20, "service": "http", "rate_per_s": 10}),
    ("password_guessing#ftp", {"attempts": 15, "service": "ftp", "rate_per_s": 10}),
    ("http_request_flood", {"requests": 30, "concurrency": 8, "rate_per_s": 40}),
    ("ddos_multi_source", {"sources": 4, "requests_per_source": 8, "concurrency": 8, "rate_per_s": 40}),
    ("udp_dns_flood", {"datagrams": 100, "rate_per_s": 60}),
    ("large_upload", {"connections": 1, "size_mb": 1}),
    ("injection_pattern", {"requests": 20, "interval_s": 0.1}),
    ("xss_pattern", {"requests": 20, "interval_s": 0.1}),
]
WARMUP = ("normal_long_session", {"session_s": 5, "interval_s": 0.25})   # normal traffic -> > 30 scoring events


def flow_key(rec):
    proto = PROTO_NUM[rec.proto]
    if rec.proto == "icmp":   # CyberSentry keys ICMP flows with ports 0
        return ((TARGET, 0), (rec.dst_ip, 0), proto)
    ends = sorted([(rec.src_ip or TARGET, int(rec.src_port)), (rec.dst_ip, int(rec.dst_port))])
    return (ends[0], ends[1], proto)


def pkt_key(p):
    ip = p[IP]
    sport = dport = 0
    if p.haslayer(TCP):
        sport, dport = p[TCP].sport, p[TCP].dport
    elif p.haslayer(UDP):
        sport, dport = p[UDP].sport, p[UDP].dport
    ends = sorted([(ip.src, sport), (ip.dst, dport)])
    return (ends[0], ends[1], ip.proto)


class ObservedIDS:
    """A CyberSentry LiveNetworkIDS with observers on its gate and packet callback."""

    def __init__(self, interface):
        self.ids = L.LiveNetworkIDS(interface=interface)
        self.events = []
        self.lock = threading.Lock()
        self.processed = 0
        self.last_pkt_time = 0.0
        self.seen_keys = set()
        gate = self.ids._apply_live_gate

        def observed_gate(fk, result):
            decision = gate(fk, result)
            with self.lock:
                self.events.append((fk, float(result.get("anomaly_score", 0.0)), bool(result.get("model_is_anomaly")),
                                    bool(decision), result.get("live_threshold")))
            return decision
        self.ids._apply_live_gate = observed_gate
        cb = self.ids.packet_callback

        def observed_cb(pkt):
            cb(pkt)
            self.processed += 1
            try:
                self.last_pkt_time = float(pkt.time)
                if pkt.haslayer(IP):
                    self.seen_keys.add(pkt_key(pkt))
            except Exception:
                pass
        self.ids.packet_callback = observed_cb

    def reset(self):
        """Fresh live state, as if CyberSentry had just been switched On."""
        self.ids._calibration_scores.clear()
        self.ids.live_threshold = None
        self.ids._flow_votes.clear()
        self.ids.extractor = L.ScapyFeatureExtractor()
        with self.lock:
            self.events = []


class Harness:
    def __init__(self):
        self.lab = lab_server.LabServer(TARGET, log=lambda m: None)
        self.ports = self.lab.start()
        self.live = ObservedIDS(IFACE)            # real-time sniffer
        self.replay = ObservedIDS(IFACE)          # fed with the captured packets
        self.pipe = self.live.ids.detector.pipeline
        self.sim = sim_engine.SimulationEngine()
        self.raw = []

    def start(self):
        L.controller.set_state("ON")
        self.t_start = time.time()
        self.sniff_thread = threading.Thread(target=self.live.ids.start_sniffing, daemon=True)
        self.sniff_thread.start()
        self.sniffer = AsyncSniffer(iface=IFACE, filter="ip", store=False, prn=self.raw.append)
        self.sniffer.start()
        time.sleep(2)

    def stop(self):
        L.controller.set_state("OFF")
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"x", (TARGET, self.ports["sink"]))
        u.close()
        self.sniff_thread.join(5)
        self.sniffer.stop()
        self.lab.stop()

    def run_profile(self, pid, params):
        r = self.sim.start(profiles.BY_ID[pid], TARGET, dict(params), lab_ports=self.ports)
        while not self.sim.wait(0.5):
            pass
        return r

    def one(self, name, params):
        pid = name.split("#")[0]
        i0, t0 = len(self.raw), time.time()
        w = self.run_profile(*WARMUP)
        i1, t1 = len(self.raw), time.time()
        r = self.run_profile(pid, params)
        time.sleep(1.5)                                 # trailing packets (RST/FIN, replies)
        i2, t2 = len(self.raw), time.time()
        wkeys = {flow_key(f) for f in w.flows}
        pkeys = {flow_key(f) for f in r.flows}

        window = [p for p in self.raw[i0:i2] if p.haslayer(IP)]
        prof_pk = [p for p in self.raw[i1:i2] if p.haslayer(IP) and pkt_key(p) in pkeys]
        feed = [p for p in window if pkt_key(p) in wkeys or pkt_key(p) in pkeys]
        background = sum(1 for p in window if pkt_key(p) not in wkeys and pkt_key(p) not in pkeys)

        # ---- LIVE (real time), measured now, without waiting for the backlog
        live_lag = time.time() - self.live.last_pkt_time if self.live.last_pkt_time else None
        live_seen = len(pkeys & self.live.seen_keys)

        # ---- CAPTURED -> CYBERSENTRY (same code, no backlog)
        rep = self.replay
        rep.reset()
        for p in feed:
            rep.ids.packet_callback(p)
        calibrated = rep.ids.live_threshold is not None
        with rep.lock:
            ev = [e for e in rep.events if e[0] in pkeys]
        flows = {k: rep.ids.extractor.flows[k] for k in pkeys if k in rep.ids.extractor.flows}
        valid, finals = 0, []
        for fs in flows.values():
            vec = L.ScapyFeatureExtractor.feature_dict_to_vector(fs.to_feature_dict())
            if len(vec) == 18 and all(math.isfinite(v) for v in vec) and vec[2] in (1.0, 6.0, 17.0):
                valid += 1
            finals.append(vec)
        final_res = self.pipe.predict(finals) if finals else []
        pk_counts = [fs.total_packets for fs in flows.values()]
        s = r.stats
        flagged_final = sum(1 for x in final_res if x["model_is_anomaly"])
        return {
            "profile": name, "ground_truth": r.ground_truth_label, "ton_type": r.ton_type, "status": r.status,
            "params": r.params,
            "generated": {"attempts": s.connection_attempts, "ok": s.successful_connections,
                          "failed": s.failed_connections, "requests": s.requests, "datagrams": s.datagrams_sent,
                          "echoes": s.icmp_echoes, "bytes_sent": s.bytes_sent, "bytes_received": s.bytes_received,
                          "flows": len(pkeys), "seconds": round(t2 - t1, 1)},
            "capture": {"profile_packets_on_adapter": len(prof_pk),
                        "profile_flows_on_adapter": len({pkt_key(p) for p in prof_pk}),
                        "background_packets_in_window": background,
                        "background_pkts_per_s": round(background / max(t2 - t0, 1e-6), 1)},
            "live_realtime": {"profile_flows_reached_by_cybersentry": live_seen,
                              "cybersentry_lag_s": round(live_lag, 1) if live_lag is not None else None,
                              "cybersentry_packets_processed_total": self.live.processed},
            "cybersentry_on_captured": {
                "flows_extracted": len(flows), "flows_with_valid_18_features": valid,
                "packets_per_flow": {"min": min(pk_counts, default=0), "max": max(pk_counts, default=0)},
                "flows_ge_5_packets": sum(1 for c in pk_counts if c >= 5),
                "flows_ge_8_packets": sum(1 for c in pk_counts if c >= 8),
                "calibrated": calibrated, "live_threshold": rep.ids.live_threshold,
                "scoring_events": len(ev), "flows_scored": len({e[0] for e in ev}),
                "median_score": sorted(e[1] for e in ev)[len(ev) // 2] if ev else None,
                "events_above_trained_threshold": sum(1 for e in ev if e[2]),
                "share_above_trained_threshold": round(sum(1 for e in ev if e[2]) / len(ev), 3) if ev else None,
                "dashboard_rows": len(ev),
                "dashboard_anomaly_rows": sum(1 for e in ev if e[3]),
                "flows_alerted_on_dashboard": len({e[0] for e in ev if e[3]})},
            "analysis_final_flow": {"flows": len(final_res), "flagged": flagged_final,
                                    "share": round(flagged_final / len(final_res), 3) if final_res else None},
            "model_threshold": self.pipe.threshold,
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--passes", type=int, default=1)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    h = Harness()
    h.start()
    results = []
    try:
        for n in range(a.passes):
            for name, params in RUNS:
                if a.only and name.split("#")[0] not in a.only:
                    continue
                res = h.one(name, params)
                res["pass"] = n + 1
                results.append(res)
                c, cs, f, lv = res["capture"], res["cybersentry_on_captured"], res["analysis_final_flow"], res["live_realtime"]
                print(f"[pass {n + 1}] {name:22s} flows={res['generated']['flows']:3d} on_adapter={c['profile_flows_on_adapter']:3d} "
                      f"pkts={c['profile_packets_on_adapter']:5d} bg={c['background_pkts_per_s']:5.1f}/s | "
                      f"extracted={cs['flows_extracted']:3d} valid={cs['flows_with_valid_18_features']:3d} "
                      f">=5pk={cs['flows_ge_5_packets']:3d} scored={cs['flows_scored']:3d} "
                      f"above_thr={cs['share_above_trained_threshold']} alerted={cs['flows_alerted_on_dashboard']} "
                      f"calib={cs['calibrated']} | final_flagged={f['flagged']}/{f['flows']} | "
                      f"live_reached={lv['profile_flows_reached_by_cybersentry']} lag={lv['cybersentry_lag_s']}s",
                      flush=True)
        summary_live = {"seconds": round(time.time() - h.t_start, 1), "packets_on_adapter": len(h.raw),
                        "packets_processed_by_live_cybersentry": h.live.processed,
                        "final_lag_s": round(time.time() - h.live.last_pkt_time, 1) if h.live.last_pkt_time else None}
    finally:
        h.stop()
    print("[live summary]", summary_live)
    out_dir = os.path.join(HERE, "results")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"live_validation_{datetime.datetime.now():%Y%m%d_%H%M%S}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"interface": IFACE, "target": TARGET, "lab_ports": h.ports, "warmup": WARMUP,
                   "live_summary": summary_live, "results": results}, f, indent=1)
    print("[+] wrote", path)


if __name__ == "__main__":
    main()
