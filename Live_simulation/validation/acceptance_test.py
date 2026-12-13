"""
acceptance_test.py - live mixed-traffic acceptance test: CyberSentry and the simulator as independent programs.

  .venv\\Scripts\\python.exe Live_simulation\\validation\\acceptance_test.py --model original|laptop_v1|laptop_v2
        [--intensity Medium] [--duration 240] [--shot file.png]

1. Opens CyberSentry's dashboard app (frontend/dashboard.py, pipeline v2, the chosen model), selects the
   loopback interface and switches monitoring On with the app's own handlers.
2. Starts the Live Simulation as a SEPARATE PROCESS (ids_test_traffic_gen.py --mixed ...). It writes its own
   ground-truth log; nothing passes between the two programs except network traffic.
3. After the run, CyberSentry finishes its open flows. Only then are CyberSentry's own records (its flow log,
   alert log and live metrics) compared with the simulator's ground truth, by 5-tuple.

Flows that match no simulator record belong to other programs on this PC and are reported as background.
"""
import argparse
import csv
import ctypes
import json
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIM_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(SIM_DIR)
SYSTEM_CODE = os.path.join(ROOT, "System Code")
for p in (SYSTEM_CODE, os.path.join(SYSTEM_CODE, "backend"), os.path.join(SYSTEM_CODE, "frontend")):
    if p not in sys.path:
        sys.path.insert(0, p)
IFACE = "Loopback Pseudo-Interface 1"


def key(proto, a, ap_, b, bp):
    return (int(proto),) + tuple(sorted([(a, int(ap_)), (b, int(bp))]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="original")
    ap.add_argument("--intensity", default="Medium")
    ap.add_argument("--duration", type=float, default=240)
    ap.add_argument("--shot")
    a = ap.parse_args()
    if a.shot:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    os.environ["CYBERSENTRY_LIVE_PIPELINE"] = "v2"
    os.environ["CYBERSENTRY_MODEL"] = a.model
    os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
    import dashboard as D

    app = D.CyberSentryApp(start_page="dashboard")
    page = app.page_instances["dashboard"]
    ids = page.ids
    assert getattr(ids, "PIPELINE", "") == "v2", "pipeline v2 not active"
    assert ids.model_label == a.model, f"requested model '{a.model}' but CyberSentry loaded '{ids.model_label}'"
    page.interface_var.set(IFACE)
    page.update_interface_status(IFACE)
    page.update_control_status("On")
    root = app.root
    state = {"proc": None, "out": [], "t_sim_start": None}
    report = {"model": ids.model_label, "threshold": ids.pipeline.threshold, "intensity": a.intensity,
              "duration_s": a.duration, "interface": IFACE}

    def start_sim():
        state["t_sim_start"] = time.time()
        cmd = [sys.executable, os.path.join(SIM_DIR, "ids_test_traffic_gen.py"), "--target", "127.0.0.1",
               "--mixed", a.intensity, "--duration", str(a.duration)]
        state["proc"] = subprocess.Popen(cmd, cwd=SIM_DIR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=lambda: state["out"].extend(state["proc"].stdout), daemon=True).start()
        root.after(int(a.duration * 500), shot)          # screenshot half way through
        root.after(2000, wait_sim)

    def shot():
        if not a.shot:
            return
        from PIL import ImageGrab
        root.attributes("-topmost", True); root.lift(); root.update(); time.sleep(0.8); root.update()
        x, y, w, h = root.winfo_rootx(), root.winfo_rooty(), root.winfo_width(), root.winfo_height()
        ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(a.shot)
        root.attributes("-topmost", False)
        m = dict(getattr(D.data_store, "live_metrics", {}) or {})
        report["dashboard_during_run"] = {
            "pipeline_status": page.pipeline_label.cget("text"), "realtime_alert": page.realtime_alert_label.cget("text"),
            "active_alert": page.active_alert_label.cget("text"),
            "packet_queue_depth": m.get("packet_queue_depth"), "flow_queue_depth": m.get("flow_queue_depth")}

    def wait_sim():
        if state["proc"].poll() is None:
            root.after(1000, wait_sim)
        else:
            root.after(15000, stop_monitoring)            # idle flows finish after 10 s

    def stop_monitoring():
        page.update_control_status("Off")                 # v2 finishes and scores every open flow
        root.after(4000, analyse)

    def analyse():
        ids.finish_pending(timeout=60)
        m = ids.metrics_snapshot()
        out = "".join(state["out"])
        sim_log = re.search(r"\[\+\] log: (.+\.json)", out)
        sim = json.load(open(sim_log.group(1).strip(), encoding="utf-8"))
        truth = {}
        for f in sim["flows"]:
            if f["proto"] in ("tcp", "udp"):
                truth[key(6 if f["proto"] == "tcp" else 17, f["src_ip"] or "127.0.0.1", f["src_port"],
                          f["dst_ip"], f["dst_port"])] = f
        rows = list(csv.DictReader(open(m["flow_log"], encoding="utf-8")))
        alerts = list(csv.DictReader(open(m["alert_log"], encoding="utf-8"))) if m.get("alert_log") else []
        t0 = state["t_sim_start"]
        dec = {"normal": {"ANOMALY": 0, "NORMAL": 0}, "attack-like": {"ANOMALY": 0, "NORMAL": 0},
               "background": {"ANOMALY": 0, "NORMAL": 0}}
        inc_labels, matched_keys = {}, set()
        by_type = {}
        for r in rows:
            k = key(r["proto"], r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"])
            fr = truth.get(k)
            lab = fr["label"] if fr else "background"
            if fr:
                matched_keys.add(k)
                t = by_type.setdefault(fr["ton_type"], {"flows": 0, "anomalous": 0, "incidents": set()})
                t["flows"] += 1
                t["anomalous"] += r["model_decision"] == "ANOMALY"
                if r["incident"]:
                    t["incidents"].add(r["incident"])
            dec[lab][r["model_decision"]] += 1
            if r["incident"]:
                inc_labels.setdefault(r["incident"], {"normal": 0, "attack-like": 0, "background": 0})[lab] += 1
        confirmed = [al for al in alerts if al["event"] == "confirmed"]

        def owner(i):
            c = inc_labels.get(str(i), {})
            return max(c, key=c.get) if c else "unknown"
        alert_rows = [{"id": al["id"], "name": al["anomaly_name"], "dr_score": round(float(al["dr_score"]), 3),
                       "flows": al["anomalous_flows"], "traffic": owner(al["id"]),
                       "composition": inc_labels.get(al["id"], {})} for al in confirmed]
        alerted_incidents = {al["id"] for al in confirmed}
        events = []
        for e in sim["params"].get("timeline", []):
            t = by_type.get(e["ton_type"], {"flows": 0, "anomalous": 0, "incidents": set()})
            events.append({"profile": e["profile"], "ton_type": e["ton_type"], "sim_flows": e["flows"],
                           "flows_scored_by_cybersentry": t["flows"], "anomalous": t["anomalous"],
                           "alerted": bool(t["incidents"] & alerted_incidents)})
        n_norm = dec["normal"]["ANOMALY"] + dec["normal"]["NORMAL"]
        n_att = dec["attack-like"]["ANOMALY"] + dec["attack-like"]["NORMAL"]
        report.update({
            "simulator": {"status": sim["status"], "flows_recorded": len(sim["flows"]), "stats": sim["stats"],
                          "events": len(events)},
            "cybersentry_metrics": {k: m.get(k) for k in (
                "packets_captured", "packets_processed", "packets_dropped_queue_full", "flows_submitted",
                "flows_dropped_queue_full", "flows_scored", "flows_rejected_error", "anomalous_decisions",
                "normal_decisions", "alerts_confirmed", "alert_updates_pattern_changed", "duplicate_alerts_suppressed",
                "inference_per_flow_s", "flow_queue_wait_s", "decision_latency_s", "packet_queue_wait_s",
                "packet_queue_depth", "flow_queue_depth", "store_rows_written", "data_store_rows_retained",
                "flow_log_rows", "tracker")},
            "flow_decisions": {
                "simulator_normal": dec["normal"], "simulator_suspicious": dec["attack-like"],
                "background_other_programs": dec["background"],
                "normal_false_positive_rate": round(dec["normal"]["ANOMALY"] / n_norm, 4) if n_norm else None,
                "suspicious_detection_rate": round(dec["attack-like"]["ANOMALY"] / n_att, 4) if n_att else None,
                "sim_flow_records_seen_by_cybersentry": f"{len(matched_keys)}/{len(truth)}"},
            "alerts": alert_rows,
            "alerts_summary": {
                "confirmed": len(confirmed),
                "on_suspicious_traffic": sum(1 for x in alert_rows if x["traffic"] == "attack-like"),
                "false_alerts_on_simulator_normal": sum(1 for x in alert_rows if x["traffic"] == "normal"),
                "false_alerts_on_background": sum(1 for x in alert_rows if x["traffic"] == "background")},
            "suspicious_events": events,
            "missed_events": [e["profile"] for e in events if not e["alerted"]],
            "flow_log": m.get("flow_log"), "alert_log": m.get("alert_log"), "simulator_log": sim_log.group(1).strip(),
        })
        path = os.path.join(HERE, "results", f"acceptance_{a.model}_{a.intensity.lower()}_{time.strftime('%Y%m%d_%H%M%S')}.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, default=str)
        print(json.dumps({k: report[k] for k in ("model", "flow_decisions", "alerts_summary", "missed_events",
                                                  "suspicious_events")}, indent=1, default=str))
        cm = report["cybersentry_metrics"]
        print("metrics:", json.dumps({k: cm[k] for k in ("packets_captured", "packets_processed",
                                                       "packets_dropped_queue_full", "flows_dropped_queue_full",
                                                       "flows_scored", "decision_latency_s", "inference_per_flow_s",
                                                       "flow_queue_wait_s")}, default=str))
        print("[+] wrote", path)
        root.after(500, root.destroy)

    root.after(10000, start_sim)
    root.after(int((a.duration + 300) * 1000), root.destroy)
    app.run()


if __name__ == "__main__":
    main()
