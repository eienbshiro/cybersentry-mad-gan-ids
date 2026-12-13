"""
capture_sim_flows.py - labelled simulator flows for the experimental model, in separate sessions per split.

  .venv\\Scripts\\python.exe "System Code\\experiments\\laptop_normal\\capture_sim_flows.py"

For each split (train / val / test) the Live Simulation runs its profiles against the loopback lab
target in a separate session with split-specific parameters, while an independent capture builds
finished flows with backend/flow_tracker.py (exactly the records the v2 live pipeline scores).
Each captured flow is labelled by matching its 5-tuple to the simulator's ground-truth records;
other programs' loopback traffic does not match and is discarded.

  train  normal profiles only (attacks are never used for training)
  val    normal + suspicious profiles (threshold selection only)
  test   normal + suspicious profiles, different parameters (reported results only)

Output: data/sim_flows.csv (split, session, profile, label, ton_type, 18 features, metadata).
ICMP ping is not included (all loopback ICMP shares endpoints, so it cannot be matched reliably).
"""
import csv
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SYSTEM_CODE = os.path.dirname(os.path.dirname(HERE))
SIM_DIR = os.path.join(os.path.dirname(SYSTEM_CODE), "Live_simulation")
sys.path[:0] = [os.path.join(SYSTEM_CODE, "backend"), SIM_DIR]
from flow_tracker import FEATURE_NAMES, FlowTracker, parse_scapy  # noqa: E402
from cybersentry_sim import engine, lab_server, profiles  # noqa: E402

IFACE = "Loopback Pseudo-Interface 1"
NORMAL = {
    "train": [("normal_web_browsing", {"requests": 40, "interval_s": 0.4}),
              ("normal_dns_lookups", {"queries": 60, "interval_s": 0.15}),
              ("normal_iot_telemetry", {"messages": 80, "interval_s": 0.1}),
              ("normal_file_transfer", {"downloads": 6, "size_kb": 384, "interval_s": 0.5}),
              ("normal_long_session", {"session_s": 20, "interval_s": 0.4})],
    "val": [("normal_web_browsing", {"requests": 20, "interval_s": 0.6}),
            ("normal_dns_lookups", {"queries": 30, "interval_s": 0.25}),
            ("normal_iot_telemetry", {"messages": 40, "interval_s": 0.2}),
            ("normal_file_transfer", {"downloads": 3, "size_kb": 1024, "interval_s": 1}),
            ("normal_long_session", {"session_s": 12, "interval_s": 0.6})],
    "test": [("normal_web_browsing", {"requests": 25, "interval_s": 0.8}),
             ("normal_dns_lookups", {"queries": 40, "interval_s": 0.3}),
             ("normal_iot_telemetry", {"messages": 50, "interval_s": 0.3}),
             ("normal_file_transfer", {"downloads": 3, "size_kb": 2048, "interval_s": 1}),
             ("normal_long_session", {"session_s": 15, "interval_s": 1.0})],
}
SUSPICIOUS = {
    "val": [("tcp_port_scan", {"port_start": 1, "port_end": 60, "rate_per_s": 30}),
            ("udp_port_probe", {"port_start": 20, "port_end": 50, "rate_per_s": 20}),
            ("dos_refused_flood", {"attempts": 40, "ports": 10, "rate_per_s": 20}),
            ("backdoor_callback", {"attempts": 15, "interval_s": 0.2}),
            ("password_guessing", {"attempts": 15, "service": "http", "rate_per_s": 8}),
            ("password_guessing", {"attempts": 10, "service": "ftp", "rate_per_s": 8}),
            ("http_request_flood", {"requests": 30, "concurrency": 6, "rate_per_s": 30}),
            ("ddos_multi_source", {"sources": 3, "requests_per_source": 8, "rate_per_s": 30}),
            ("udp_dns_flood", {"datagrams": 60, "rate_per_s": 40}),
            ("injection_pattern", {"requests": 15, "interval_s": 0.1}),
            ("xss_pattern", {"requests": 15, "interval_s": 0.1}),
            ("large_upload", {"connections": 1, "size_mb": 2})],
    "test": [("tcp_port_scan", {"port_start": 100, "port_end": 200, "rate_per_s": 30}),
             ("udp_port_probe", {"port_start": 60, "port_end": 100, "rate_per_s": 20}),
             ("dos_refused_flood", {"attempts": 60, "ports": 20, "rate_per_s": 25}),
             ("backdoor_callback", {"attempts": 20, "interval_s": 0.3}),
             ("password_guessing", {"attempts": 20, "service": "http", "rate_per_s": 6}),
             ("password_guessing", {"attempts": 15, "service": "ftp", "rate_per_s": 6}),
             ("http_request_flood", {"requests": 40, "concurrency": 8, "rate_per_s": 35}),
             ("ddos_multi_source", {"sources": 4, "requests_per_source": 10, "rate_per_s": 35}),
             ("udp_dns_flood", {"datagrams": 80, "rate_per_s": 45}),
             ("injection_pattern", {"requests": 20, "interval_s": 0.15}),
             ("xss_pattern", {"requests": 20, "interval_s": 0.15}),
             ("large_upload", {"connections": 1, "size_mb": 3})],
}


def tuple_key(proto, a_ip, a_port, b_ip, b_port):
    return (proto,) + tuple(sorted([(a_ip, int(a_port)), (b_ip, int(b_port))]))


def main():
    from scapy.all import AsyncSniffer
    lab = lab_server.LabServer("127.0.0.1", log=lambda m: None)
    ports = lab.start()
    tracker = FlowTracker()
    finished, lock = [], threading.Lock()

    def on_pkt(p):
        info = parse_scapy(p)
        if info is not None:
            with lock:
                finished.extend(tracker.update(info))

    sn = AsyncSniffer(iface=IFACE, filter="ip", store=False, prn=on_pkt)
    sn.start()
    time.sleep(2)
    sim = engine.SimulationEngine()
    out_rows = []
    try:
        for split in ("train", "val", "test"):
            runs = NORMAL[split] + SUSPICIOUS.get(split, [])
            for i, (pid, prm) in enumerate(runs):
                r = sim.start(profiles.BY_ID[pid], "127.0.0.1", dict(prm), lab_ports=ports)
                while not sim.wait(0.3):
                    pass
                time.sleep(12)                       # let idle flows of this run finish (10 s idle timeout)
                with lock:
                    finished.extend(tracker.sweep())
                    batch, finished[:] = list(finished), []
                truth = {}
                for fr in r.flows:
                    if fr.proto in ("tcp", "udp"):
                        truth[tuple_key(6 if fr.proto == "tcp" else 17, fr.src_ip or "127.0.0.1", fr.src_port,
                                        fr.dst_ip, fr.dst_port)] = fr
                matched = 0
                for f in batch:
                    k = tuple_key(f.proto, f.orig_ip, f.orig_port, f.resp_ip, f.resp_port)
                    fr = truth.get(k)
                    if fr is None:
                        continue
                    matched += 1
                    feats = f.features()
                    out_rows.append([split, f"{split}-{i:02d}", pid + (f"#{prm.get('service')}" if pid == "password_guessing" else ""),
                                     r.ground_truth_label, r.ton_type, f.end_reason, f.conn_state(), f.conn_id, f.segment]
                                    + [feats[n] for n in FEATURE_NAMES])
                print(f"[{split}] {pid:22s} sim flows {len(r.flows):4d}  captured+matched {matched:4d}", flush=True)
    finally:
        sn.stop()
        lab.stop()
    path = os.path.join(HERE, "data", "sim_flows.csv")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["split", "session", "profile", "label", "ton_type", "end_reason", "conn_state", "conn_id", "segment"]
                   + FEATURE_NAMES)
        w.writerows(out_rows)
    print(f"[+] wrote {path}: {len(out_rows)} labelled flows")


if __name__ == "__main__":
    main()
