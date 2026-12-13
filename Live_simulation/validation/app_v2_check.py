"""
app_v2_check.py - run a REAL CyberSentry app with the v2 pipeline, drive simulator traffic on loopback,
and read back what the running dashboard displays.

  .venv\\Scripts\\python.exe Live_simulation\\validation\\app_v2_check.py dashboard|single [--shot out.png]

Only the app's own handlers are used to select the interface and switch monitoring On.
Nothing is injected into CyberSentry: alerts can only come from its own capture and inference.
"""
import argparse
import ctypes
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIM_DIR = os.path.dirname(HERE)
SYSTEM_CODE = os.path.join(os.path.dirname(SIM_DIR), "System Code")
for p in (SIM_DIR, SYSTEM_CODE, os.path.join(SYSTEM_CODE, "backend"), os.path.join(SYSTEM_CODE, "frontend")):
    if p not in sys.path:
        sys.path.insert(0, p)
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
IFACE = "Loopback Pseudo-Interface 1"
PLAN = [("normal_web_browsing", {"requests": 10, "interval_s": 0.5}),
        ("tcp_port_scan", {"port_start": 1, "port_end": 80, "rate_per_s": 30}),
        ("dos_refused_flood", {"attempts": 60, "rate_per_s": 30})]


def canvas_texts(c):
    return [c.itemcget(i, "text") for i in c.find_all() if c.type(i) == "text"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("app", choices=["dashboard", "single"])
    ap.add_argument("--shot")
    a = ap.parse_args()
    if a.shot:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    from cybersentry_sim import engine, lab_server, profiles
    out = {"app": a.app}

    if a.app == "dashboard":
        import dashboard as D
        app = D.CyberSentryApp(start_page="dashboard")
        page = app.page_instances["dashboard"]
        page.interface_var.set(IFACE)
        page.update_interface_status(IFACE)
        page.update_control_status("On")
        ids = page.ids
        store = D.data_store
    else:
        import CyberSentry_single as S
        app = S.CyberSentryApp()
        app.selected_interface = IFACE
        app.show_page("dashboard")
        page = app.current_page
        page.update_control_status("On")        # the single app starts Off (since 2026-11-21); click On
        ids = app.live_ids
        store = S.data_store_for_status()
    root = app.root
    out["pipeline"] = getattr(ids, "PIPELINE", "?")
    out["model"] = getattr(ids, "model_label", "?")
    lab = lab_server.LabServer("127.0.0.1", log=lambda m: None)
    ports = lab.start()
    sim = engine.SimulationEngine()
    plan = list(PLAN)
    runs = []

    def next_profile():
        if not plan:
            root.after(15000, read_back)      # flows finish on RST at once; idle ones after 10 s
            return
        pid, prm = plan.pop(0)
        r = sim.start(profiles.BY_ID[pid], "127.0.0.1", prm, lab_ports=ports)
        runs.append(r)

        def wait():
            if sim.running:
                root.after(300, wait)
            else:
                root.after(500, next_profile)
        wait()

    def read_back():
        root.update()
        m = dict(getattr(store, "live_metrics", {}) or {})
        out["runs"] = [{"profile": r.profile_id, "status": r.status, "flows": len(r.flows)} for r in runs]
        out["metrics"] = {k: m.get(k) for k in ("packets_captured", "packets_processed", "packets_dropped_queue_full",
                                                "flows_scored", "anomalous_decisions", "normal_decisions",
                                                "alerts_confirmed", "duplicate_alerts_suppressed",
                                                "alert_updates_pattern_changed", "packet_queue_depth",
                                                "flow_queue_depth", "decision_latency_s", "inference_per_flow_s")}
        out["store_alerts"] = [{k: al[k] for k in ("id", "anomaly_name", "dr_score", "anomalous_flows", "suggested_action")}
                               for al in getattr(store, "alerts", [])[:5]]
        if a.app == "dashboard":
            out["ui_pipeline_status"] = page.pipeline_label.cget("text")
            out["ui_realtime_alert"] = page.realtime_alert_label.cget("text")
            out["ui_active_alert"] = page.active_alert_label.cget("text")
            c = page.anomaly_canvas
            page.draw_anomaly_table(c, c.winfo_width(), c.winfo_height())
            out["ui_alert_table"] = canvas_texts(c)
        else:
            page.refresh_dashboard_display()
            out["ui_pipeline_status"] = page.lbl_pipeline.cget("text")
            out["ui_active_alert"] = page.lbl_active_alert.cget("text")
            c = page.anomaly_canvas
            page.draw_anomaly_table(c)
            out["ui_alert_table"] = canvas_texts(c)
            out["app_detected_anomalies"] = [list(map(str, x)) for x in app.detected_anomalies[:5]]
        if a.shot:
            root.attributes("-topmost", True); root.lift(); root.update(); time.sleep(0.8); root.update()
            from PIL import ImageGrab
            x, y, w, h = root.winfo_rootx(), root.winfo_rooty(), root.winfo_width(), root.winfo_height()
            ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(a.shot)
            root.attributes("-topmost", False)
        print(json.dumps(out, indent=1, default=str))
        lab.stop()
        root.after(200, root.destroy)

    root.after(5000, next_profile)
    root.after(240000, root.destroy)
    root.mainloop()


if __name__ == "__main__":
    main()
