"""
alert_trace.py - where do CyberSentry's live alerts get suppressed?

  .venv\\Scripts\\python.exe Live_simulation\\validation\\alert_trace.py

For each profile the simulator runs on loopback, every packet is captured, and the packets are fed
(in capture order) to a fresh, unmodified CyberSentry LiveNetworkIDS through its own packet_callback.
For every scoring event the trace records:

  raw            anomaly score and reconstruction MSE from the MAD-GAN pipeline
  trained        decision against the trained threshold (score > -0.12579)       [model output]
  calibrated     the live threshold in force and the decision against it        [gate step 1]
  vote           the flow's anomalous votes in its last 5 events, need 4        [gate step 2]
  gate           the final live decision written to data_store                  [what both dashboards show]

Two CyberSentry scenarios (both real behaviour):
  warm   normal traffic first (calibration happens on normal traffic), then the profile
  cold   the profile right after switching On (calibration happens on the profile itself)

One counterfactual (ANALYSIS ONLY, not CyberSentry behaviour): the same gate code on a separate
instance with the live threshold fixed at the trained threshold, to separate the effect of the
calibration from the effect of the vote/packet rules. Nothing in CyberSentry is modified.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from live_validation import (IFACE, TARGET, WARMUP, flow_key, pkt_key, L, AsyncSniffer, IP,  # noqa: E402
                             lab_server, profiles, sim_engine)

PLAN = [
    ("normal_web_browsing", {"requests": 10, "interval_s": 0.5}),
    ("normal_iot_telemetry", {"messages": 30, "interval_s": 0.1}),
    ("backdoor_callback", {"attempts": 20, "interval_s": 0.2}),
    ("password_guessing", {"attempts": 20, "service": "http", "rate_per_s": 10}),
    ("normal_file_transfer", {"downloads": 2, "size_kb": 128, "interval_s": 1}),
    ("tcp_port_scan", {"port_start": 1, "port_end": 60, "concurrency": 4, "rate_per_s": 30, "timeout_s": 0.5}),
]


class TracedIDS:
    def __init__(self, fixed_threshold=None):
        self.ids = L.LiveNetworkIDS(interface=IFACE)
        self.fixed = fixed_threshold
        self.events = []
        gate = self.ids._apply_live_gate

        def traced(fk, result):
            if self.fixed is not None:                 # counterfactual only
                self.ids.live_threshold = self.fixed
            decision = gate(fk, result)
            reason = str(result.get("decision_reason", ""))
            votes = None
            if "evidence:" in reason:
                a, b = reason.split("evidence:")[1].strip().split("/")
                votes = (int(a), int(b))
            lt = result.get("live_threshold")
            self.events.append({
                "flow": fk, "score": float(result["anomaly_score"]), "mse": float(result["reconstruction_error"]),
                "trained": bool(result["model_is_anomaly"]),
                "live_threshold": lt, "calibrating": result.get("live_decision") == "CALIBRATING",
                "calibrated": (lt is not None and float(result["anomaly_score"]) > lt),
                "votes": votes, "gate": bool(decision)})
            return decision
        self.ids._apply_live_gate = traced

    def reset(self):
        self.ids._calibration_scores.clear()
        self.ids.live_threshold = None
        self.ids._flow_votes.clear()
        self.ids.extractor = L.ScapyFeatureExtractor()
        self.events = []

    def feed(self, packets):
        rows_before = L.data_store.stats.get("anomaly", 0), L.data_store.stats.get("normal", 0)
        self.inference_calls = 0
        det = self.ids.detector
        orig = det.predict_single

        def counted(x):
            self.inference_calls += 1
            return orig(x)
        det.predict_single = counted
        try:
            for p in packets:
                self.ids.packet_callback(p)
        finally:
            det.predict_single = orig
        return (L.data_store.stats.get("anomaly", 0) - rows_before[0],
                L.data_store.stats.get("normal", 0) - rows_before[1])


def summarise(events, keys, rows):
    ev = [e for e in events if e["flow"] in keys]
    flows = {}
    for e in ev:
        flows.setdefault(e["flow"], []).append(e)
    n = len(ev)
    calib_ev = [e for e in ev if not e["calibrating"]]
    lt = [e["live_threshold"] for e in ev if e["live_threshold"] is not None]
    scores = sorted(e["score"] for e in ev)
    return {
        "scoring_events": n,
        "flows_scored": len(flows),
        "raw_score": {"min": scores[0] if scores else None, "median": scores[n // 2] if scores else None,
                      "max": scores[-1] if scores else None},
        "raw_mse_median": sorted(e["mse"] for e in ev)[n // 2] if ev else None,
        "above_trained_threshold": sum(e["trained"] for e in ev),
        "events_during_calibration": sum(e["calibrating"] for e in ev),
        "live_threshold": (min(lt), max(lt)) if lt else None,
        "above_live_threshold": sum(e["calibrated"] for e in calib_ev),
        "flows_with_4_of_5_votes": sum(1 for f in flows.values() if any(e["votes"] and e["votes"][0] >= 4 for e in f)),
        "max_votes_any_flow": max((e["votes"][0] for e in ev if e["votes"]), default=0),
        "max_events_per_flow": max((len(f) for f in flows.values()), default=0),
        "gate_anomaly_events": sum(e["gate"] for e in ev),
        "flows_alerted": sum(1 for f in flows.values() if any(e["gate"] for e in f)),
        "dashboard_rows_written_anomaly_normal": rows,
    }


def main():
    lab = lab_server.LabServer(TARGET, log=lambda m: None)
    ports = lab.start()
    sim = sim_engine.SimulationEngine()
    real = TracedIDS()
    pipe = real.ids.detector.pipeline
    counter = TracedIDS(fixed_threshold=pipe.threshold)
    raw = []
    sn = AsyncSniffer(iface=IFACE, filter="ip", store=False, prn=raw.append)
    sn.start()
    time.sleep(2)
    out = {"trained_threshold": pipe.threshold, "lab_ports": ports, "profiles": {}}

    def run(pid, params):
        r = sim.start(profiles.BY_ID[pid], TARGET, dict(params), lab_ports=ports)
        while not sim.wait(0.3):
            pass
        return r

    try:
        for pid, params in PLAN:
            i0 = len(raw)
            w = run(*WARMUP)
            i1 = len(raw)
            r = run(pid, params)
            time.sleep(1.5)
            i2 = len(raw)
            wk, pk = {flow_key(f) for f in w.flows}, {flow_key(f) for f in r.flows}
            warm_pkts = [p for p in raw[i0:i1] if p.haslayer(IP) and pkt_key(p) in wk]
            prof_pkts = [p for p in raw[i1:i2] if p.haslayer(IP) and pkt_key(p) in pk]
            per_flow = {}
            for p in prof_pkts:
                per_flow[pkt_key(p)] = per_flow.get(pkt_key(p), 0) + 1
            counts = sorted(per_flow.values())
            res = {"flows": len(pk), "packets": len(prof_pkts),
                   "packets_per_flow": {"min": counts[0] if counts else 0, "max": counts[-1] if counts else 0,
                                        "flows_ge_5": sum(c >= 5 for c in counts),
                                        "flows_ge_8": sum(c >= 8 for c in counts)},
                   "flows_captured": len(per_flow)}
            real.reset()
            real.feed(warm_pkts)
            res["warm_live_threshold_after_warmup"] = real.ids.live_threshold
            rows = real.feed(prof_pkts)
            res["warm (CyberSentry as deployed)"] = summarise(real.events, pk, rows)
            res["warm (CyberSentry as deployed)"]["inference_calls"] = real.inference_calls
            res["flows_in_cybersentry_extractor"] = sum(1 for k in pk if k in real.ids.extractor.flows)
            real.reset()
            rows = real.feed(prof_pkts)
            res["cold (CyberSentry as deployed)"] = summarise(real.events, pk, rows)
            counter.reset()
            rows = counter.feed(prof_pkts)
            res["counterfactual: calibration off, trained threshold + vote (analysis only)"] = \
                summarise(counter.events, pk, rows)
            out["profiles"][pid] = res
            w_ = res["warm (CyberSentry as deployed)"]
            c_ = res["cold (CyberSentry as deployed)"]
            f_ = res["counterfactual: calibration off, trained threshold + vote (analysis only)"]
            print(f"{pid:22s} pkts/flow={res['packets_per_flow']} extractor_flows={res['flows_in_cybersentry_extractor']} "
                  f"inference_calls={w_['inference_calls']} events={w_['scoring_events']:4d} above_trained={w_['above_trained_threshold']:4d} "
                  f"live_thr={res['warm_live_threshold_after_warmup']} above_live={w_['above_live_threshold']:4d} "
                  f"4of5flows={w_['flows_with_4_of_5_votes']} alerted={w_['flows_alerted']} | cold: calib_ev="
                  f"{c_['events_during_calibration']} alerted={c_['flows_alerted']} | no-calib: alerted={f_['flows_alerted']}"
                  f"/{f_['flows_scored']} scored", flush=True)
    finally:
        sn.stop()
        lab.stop()
    path = os.path.join(HERE, "results", f"alert_trace_{time.strftime('%Y%m%d_%H%M%S')}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, default=str)
    print("[+] wrote", path)


if __name__ == "__main__":
    main()
