"""
dashboard_check.py - the real CyberSentry dashboard (frontend/dashboard.py) watching simulator traffic.

  .venv\\Scripts\\python.exe Live_simulation\\validation\\dashboard_check.py [profile_id ...]

Opens CyberSentry's dashboard app, selects the "Loopback Pseudo-Interface 1" capture interface and
clicks On (the app's own handlers), measures how fast its live pipeline processes packets (only one
model instance running), runs simulator profiles against the lab target, then reads what the
dashboard shows (its labels and data_store). Nothing in CyberSentry is modified; the harness only
counts packets via a wrapper on the running instance's packet_callback.
"""
import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIM_DIR = os.path.dirname(HERE)
SYSTEM_CODE = os.path.join(os.path.dirname(SIM_DIR), "System Code")
for p in (SIM_DIR, SYSTEM_CODE, os.path.join(SYSTEM_CODE, "backend"), os.path.join(SYSTEM_CODE, "frontend")):
    if p not in sys.path:
        sys.path.insert(0, p)
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

from scapy.all import AsyncSniffer  # noqa: E402

import dashboard as D  # noqa: E402  (CyberSentry)
from cybersentry_sim import engine, lab_server, profiles  # noqa: E402

IFACE = "Loopback Pseudo-Interface 1"
PLAN = sys.argv[1:] or ["password_guessing", "tcp_port_scan"]
PARAMS = {"password_guessing": {"attempts": 15, "rate_per_s": 5},
          "tcp_port_scan": {"port_start": 1, "port_end": 40, "rate_per_s": 20},
          "normal_web_browsing": {"requests": 8, "interval_s": 0.5}}

out = {"interface": IFACE, "steps": []}
app = D.CyberSentryApp(start_page="dashboard")
dash = app.page_instances["dashboard"]
lab = lab_server.LabServer("127.0.0.1", log=lambda m: None)
ports = lab.start()
sim = engine.SimulationEngine()
counter = {"processed": 0, "last": 0.0}
arrived = []
store = D.data_store


def labels():
    return {"status": dash.status_label.cget("text"), "realtime_alert": dash.realtime_alert_label.cget("text"),
            "active_alert": dash.active_alert_label.cget("text"), "result": dash.result_label.cget("text"),
            "stats": dict(store.stats), "latest_rows": [list(map(str, r[:4])) for r in store.logs[:3]]}


def step_on():
    dash.interface_var.set(IFACE)
    dash.update_interface_status(IFACE)
    cb = dash.ids.packet_callback

    def counted(pkt):
        cb(pkt)
        counter["processed"] += 1
        counter["last"] = float(pkt.time)
    dash.ids.packet_callback = counted
    dash.update_control_status("On")
    out["controller_state_after_On"] = D.controller.get_state()
    out["selected_interface"] = app.selected_interface
    global sniffer
    sniffer = AsyncSniffer(iface=IFACE, filter="ip", store=False, prn=lambda p: arrived.append(time.time()))
    sniffer.start()
    out["t_on"] = time.time()
    app.root.after(60000, step_idle_measured)


def step_idle_measured():
    t = time.time() - out["t_on"]
    out["idle_60s"] = {"packets_arrived": len(arrived), "packets_processed": counter["processed"],
                       "arrival_pkts_per_s": round(len(arrived) / t, 2),
                       "processed_pkts_per_s": round(counter["processed"] / t, 2),
                       "lag_s": round(time.time() - counter["last"], 1) if counter["last"] else None}
    run_next()


def run_next():
    if not PLAN:
        app.root.after(1000, finish)
        return
    pid = PLAN.pop(0)
    before = labels()
    r = sim.start(profiles.BY_ID[pid], "127.0.0.1", PARAMS.get(pid, {}), lab_ports=ports)

    def wait():
        if sim.running:
            app.root.after(500, wait)
            return
        app.root.after(240000, lambda: record(pid, r, before))
    wait()


def record(pid, r, before):
    clients = {f"{f.src_ip or '127.0.0.1'}:{f.src_port} <->" for f in r.flows}
    rows = [x for x in store.logs if any(c in str(x[3]) for c in clients)]
    out["steps"].append({"profile": pid, "run_status": r.status, "flows": len(r.flows), "before": before,
                         "after_240s": labels(), "dashboard_rows_for_this_profile_in_last_100": len(rows),
                         "of_which_ANOMALY": sum(1 for x in rows if str(x[1]).upper() == "ANOMALY"),
                         "processed_so_far": counter["processed"], "arrived_so_far": len(arrived),
                         "lag_s": round(time.time() - counter["last"], 1) if counter["last"] else None})
    run_next()


def finish():
    dash.update_control_status("Off")
    sniffer.stop()
    lab.stop()
    t = time.time() - out["t_on"]
    out["overall"] = {"seconds": round(t, 1), "packets_arrived": len(arrived), "packets_processed": counter["processed"],
                      "processed_pkts_per_s": round(counter["processed"] / t, 2),
                      "arrival_pkts_per_s": round(len(arrived) / t, 2)}
    path = os.path.join(HERE, "results", f"dashboard_check_{time.strftime('%Y%m%d_%H%M%S')}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))
    print("[+] wrote", path)
    app.root.destroy()


app.root.after(3000, step_on)
app.root.after(900000, app.root.destroy)
app.run()
