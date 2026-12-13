"""
collect_normal_flows.py - controlled collection of this laptop's NORMAL network traffic (metadata only).

  .venv\\Scripts\\python.exe "System Code\\experiments\\laptop_normal\\collect_normal_flows.py" --iface Wi-Fi --minutes 50

What is stored (one row per finished flow, built by backend/flow_tracker.py):
  relative start/end time, protocol, finish reason, approximate connection state,
  direction (outbound/inbound/local-broadcast), and the model's 18 flow features
  (ports, durations, packet and byte counts and the derived rates/ratios).
What is NOT stored: payloads, IP addresses, host names, DNS names, URLs.

Rules for using the data as "normal":
  * collect on the Wi-Fi/Ethernet adapter while the laptop is used normally;
  * the Live Simulation must not target this adapter during collection (it uses loopback by default);
  * the collection period, interface and counts are written to <out>/collection_meta.json.

Output: System Code/experiments/laptop_normal/data/laptop_normal_flows.csv (+ meta), kept separate from the
original research data.
"""
import argparse
import csv
import datetime
import ipaddress
import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SYSTEM_CODE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))
from flow_tracker import FEATURE_NAMES, FlowTracker, parse_scapy  # noqa: E402


def local_addresses(iface_name):
    from scapy.all import conf
    for i in conf.ifaces.values():
        if i.name == iface_name:
            return {getattr(i, "ip", None)} - {None}
    return set()


def direction(flow, local):
    try:
        dst = ipaddress.ip_address(flow.resp_ip)
        if dst.is_multicast or flow.resp_ip.endswith(".255"):
            return "local-broadcast"
    except ValueError:
        pass
    return "outbound" if flow.orig_ip in local else "inbound"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="Wi-Fi")
    ap.add_argument("--minutes", type=float, default=50)
    ap.add_argument("--out", default=os.path.join(HERE, "data"))
    a = ap.parse_args()
    from scapy.all import AsyncSniffer

    os.makedirs(a.out, exist_ok=True)
    session = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    # one file per collection session, so an interrupted session never overwrites earlier data
    path = os.path.join(a.out, f"laptop_normal_flows_{session}.csv")
    local = local_addresses(a.iface)
    tracker = FlowTracker()
    t0 = time.time()
    lock = threading.Lock()
    rows = []
    cols = ["t_start_s", "t_end_s", "ip_proto", "end_reason", "conn_state", "direction"] + FEATURE_NAMES

    def emit(flows):
        with lock:
            for f in flows:
                feats = f.features()
                rows.append([round(f.start - t0, 3), round(f.last - t0, 3), f.proto, f.end_reason, f.conn_state(),
                             direction(f, local)] + [feats[n] for n in FEATURE_NAMES])

    def on_packet(pkt):
        info = parse_scapy(pkt)
        if info is not None:
            emit(tracker.update(info))

    sn = AsyncSniffer(iface=a.iface, filter="ip", store=False, prn=on_packet)
    sn.start()
    started = datetime.datetime.now().isoformat(timespec="seconds")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        written = 0
        end = t0 + a.minutes * 60
        while time.time() < end:
            time.sleep(1.0)
            emit(tracker.sweep())
            with lock:
                batch, rows[:] = list(rows), []
            w.writerows(batch)
            written += len(batch)
            fh.flush()
            if int(time.time() - t0) % 60 == 0:
                print(f"[{(time.time() - t0) / 60:5.1f} min] flows written {written}, active {tracker.active_count()}, "
                      f"packets {tracker.stats['packets']}", flush=True)
        sn.stop()
        emit(tracker.flush())
        with lock:
            w.writerows(rows)
            written += len(rows)
    meta = {"interface": a.iface, "started": started, "ended": datetime.datetime.now().isoformat(timespec="seconds"),
            "minutes": a.minutes, "flows": written, "tracker_stats": tracker.stats,
            "stored": "flow metadata only: no payloads, no IP addresses",
            "tracker_settings": {"tcp_idle": tracker.tcp_idle, "udp_idle": tracker.udp_idle,
                                 "icmp_idle": tracker.icmp_idle, "fin_grace": tracker.fin_grace,
                                 "active_timeout": tracker.active_timeout}}
    meta["session"] = session
    meta["file"] = os.path.basename(path)
    with open(os.path.join(a.out, f"collection_meta_{session}.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=1)
    print("[+] done:", json.dumps(meta))


if __name__ == "__main__":
    main()
