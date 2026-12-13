"""
latency_probe.py - where does CyberSentry's live monitoring lose time?

  .venv\\Scripts\\python.exe Live_simulation\\validation\\latency_probe.py

One unmodified CyberSentry LiveNetworkIDS sniffs the loopback adapter in real time (the only model
instance running). Timers are wrapped around its stages on the instance (observation only):

  queue wait   packet capture time (pkt.time) -> CyberSentry starts handling it
  extraction   ScapyFeatureExtractor.process_packet
  inference    detector.predict_single (generator + discriminator + Isolation Forest)
  gate         _apply_live_gate
  store        data_store.add_packet_result (what the dashboards poll every 0.25-1 s)

An independent capture records every packet on the adapter; matching packet signatures
(src, dst, proto, IP id, length) shows whether CyberSentry processed or dropped each one.

Phases: idle 60 s -> low traffic (web browsing) -> high traffic (HTTP flood + port scan)
-> recovery (no simulation, up to 15 min) until CyberSentry has caught up.
"""
import json
import os
import statistics
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from live_validation import IFACE, TARGET, L, AsyncSniffer, IP, lab_server, profiles, sim_engine  # noqa: E402

PHASES = [
    ("idle", None, None, 60),
    ("low: web browsing", "normal_web_browsing", {"requests": 10, "interval_s": 1.0}, None),
    ("high: HTTP flood", "http_request_flood", {"requests": 60, "concurrency": 8, "rate_per_s": 30}, None),
    ("high: port scan", "tcp_port_scan", {"port_start": 1, "port_end": 100, "rate_per_s": 30}, None),
]


def sig(p):
    ip = p[IP]
    return (ip.src, ip.dst, ip.proto, ip.id, ip.len)


def main():
    lab = lab_server.LabServer(TARGET, log=lambda m: None)
    ports = lab.start()
    ids = L.LiveNetworkIDS(interface=IFACE)
    rec = []                      # per packet handled: dict of timings
    lock = threading.Lock()
    cur = {}

    def timed(obj, name, key):
        f = getattr(obj, name)

        def w(*a, **k):
            t = time.perf_counter()
            try:
                return f(*a, **k)
            finally:
                cur[key] = cur.get(key, 0.0) + time.perf_counter() - t
        setattr(obj, name, w)
    timed(ids.extractor, "process_packet", "extraction")
    timed(ids.detector, "predict_single", "inference")
    timed(ids, "_apply_live_gate", "gate")
    timed(L.data_store, "add_packet_result", "store")
    cb = ids.packet_callback

    def handled(pkt):
        cur.clear()
        start = time.time()
        cb(pkt)
        end = time.time()
        if pkt.haslayer(IP):
            with lock:
                rec.append({"captured": float(pkt.time), "start": start, "end": end, "sig": sig(pkt),
                            "scored": "inference" in cur, **{k: v for k, v in cur.items()}})
    ids.packet_callback = handled

    arrived = []
    sn = AsyncSniffer(iface=IFACE, filter="ip", store=False,
                      prn=lambda p: arrived.append((time.time(), sig(p))) if p.haslayer(IP) else None)
    sn.start()
    L.controller.set_state("ON")
    th = threading.Thread(target=ids.start_sniffing, daemon=True)
    th.start()
    time.sleep(2)
    sim = sim_engine.SimulationEngine()
    marks = []
    t0 = time.time()
    for name, pid, params, seconds in PHASES:
        a = time.time()
        if pid:
            r = sim.start(profiles.BY_ID[pid], TARGET, dict(params), lab_ports=ports)
            while not sim.wait(0.3):
                pass
        else:
            time.sleep(seconds)
        marks.append((name, a, time.time()))
        print(f"phase {name}: {time.time() - a:.0f}s, arrived {len(arrived)}, handled {len(rec)}", flush=True)

    sim_end = time.time()
    # recovery: wait until CyberSentry handles a packet captured after sim_end (or 15 min)
    caught = None
    nudge = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
    while time.time() - sim_end < 900:
        with lock:
            last = rec[-1]["captured"] if rec else 0
        if last >= sim_end:
            caught = time.time() - sim_end
            break
        nudge.sendto(b"n", (TARGET, ports["sink"]))
        time.sleep(2)
    marks.append(("recovery", sim_end, time.time()))
    print(f"recovery: caught up after {caught}s" if caught else "recovery: NOT caught up within 900 s", flush=True)
    L.controller.set_state("OFF")
    nudge.sendto(b"x", (TARGET, ports["sink"]))
    th.join(10)
    time.sleep(1)
    sn.stop()
    lab.stop()

    # ---- analysis
    with lock:
        R = list(rec)

    def stats(vals):
        vals = [v for v in vals if v is not None]
        if not vals:
            return None
        vals.sort()
        return {"n": len(vals), "mean": round(statistics.mean(vals), 3), "p50": round(vals[len(vals) // 2], 3),
                "p95": round(vals[int(len(vals) * 0.95) - 1], 3), "max": round(vals[-1], 3)}

    phases = {}
    for name, a, b in marks:
        sel = [x for x in R if a <= x["captured"] < b]
        arr = [x for x in arrived if a <= x[0] < b]
        phases[name] = {
            "seconds": round(b - a, 1), "packets_arrived": len(arr),
            "arrival_pkts_per_s": round(len(arr) / max(b - a, 1e-6), 2),
            "handled_packets_captured_in_phase": len(sel),
            "end_to_end_latency_s": stats([x["end"] - x["captured"] for x in sel]),
            "queue_wait_s": stats([x["start"] - x["captured"] for x in sel]),
        }
    scored = [x for x in R if x["scored"]]
    unscored = [x for x in R if not x["scored"]]
    arrived_sigs = {}
    for _, s in arrived:
        arrived_sigs[s] = arrived_sigs.get(s, 0) + 1
    handled_sigs = {}
    for x in R:
        handled_sigs[x["sig"]] = handled_sigs.get(x["sig"], 0) + 1
    missing = sum(max(0, n - handled_sigs.get(s, 0)) for s, n in arrived_sigs.items())
    # backlog / lag over time (10 s buckets): what had arrived on the adapter vs what CyberSentry had finished
    timeline = []
    t_end = max([x["end"] for x in R] + [a[0] for a in arrived] + [t0])
    arr_times = sorted(a[0] for a in arrived)
    fin = sorted((x["end"], x["captured"]) for x in R)
    import bisect
    t = t0
    while t <= t_end + 10:
        n_arr = bisect.bisect_right(arr_times, t)
        k = bisect.bisect_right(fin, (t, float("inf")))
        last_cap = fin[k - 1][1] if k else None
        phase = next((nm for nm, a, b in marks if a <= t < b), "after")
        timeline.append({"t_s": round(t - t0), "phase": phase, "arrived": n_arr, "finished": k,
                         "backlog_packets": n_arr - k,
                         "lag_s": round(t - last_cap, 1) if last_cap else None})
        t += 10
    stage_counts = {
        "captured_on_adapter (independent)": len(arrived),
        "entered CyberSentry packet_callback": len(R),
        "flow extraction": sum(1 for x in R if "extraction" in x),
        "passed 5-packet minimum -> MAD-GAN inference": sum(1 for x in R if "inference" in x),
        "live gate": sum(1 for x in R if "gate" in x),
        "data_store rows written (dashboard source)": sum(1 for x in R if "store" in x),
    }
    writes = stage_counts["data_store rows written (dashboard source)"]
    integrity = {
        "packets never submitted to inference (flow < 5 packets so far)":
            stage_counts["flow extraction"] - stage_counts["passed 5-packet minimum -> MAD-GAN inference"],
        "rows retained in data_store.logs at end (cap 100)": len(L.data_store.logs),
        "rows processed but overwritten in data_store.logs": max(0, writes - len(L.data_store.logs)),
        "data_store.stats totals (never overwritten)": dict(L.data_store.stats),
        "packets captured but not handled when monitoring stopped":
            stage_counts["captured_on_adapter (independent)"] - stage_counts["entered CyberSentry packet_callback"],
    }
    out = {
        "timeline_10s": timeline,
        "stage_counts": stage_counts,
        "event_integrity": integrity,
        "phases": phases,
        "per_packet_cost_s": {
            "scored_packets_total": stats([x["end"] - x["start"] for x in scored]),
            "unscored_packets_total": stats([x["end"] - x["start"] for x in unscored]),
            "extraction": stats([x.get("extraction") for x in R]),
            "inference": stats([x.get("inference") for x in scored]),
            "gate": stats([x.get("gate") for x in scored]),
            "store": stats([x.get("store") for x in scored]),
        },
        "share_of_packets_scored": round(len(scored) / max(len(R), 1), 3),
        "max_sustainable_pkts_per_s_if_all_scored": round(1 / statistics.mean([x["end"] - x["start"] for x in scored]), 2)
        if scored else None,
        "totals": {"arrived": len(arrived), "handled": len(R), "arrived_not_handled": missing},
        "recovered_after_s": caught,
    }
    path = os.path.join(HERE, "results", f"latency_probe_{time.strftime('%Y%m%d_%H%M%S')}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))
    print("[+] wrote", path)


if __name__ == "__main__":
    main()
