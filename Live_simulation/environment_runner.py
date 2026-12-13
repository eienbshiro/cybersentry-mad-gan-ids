"""
environment_runner.py - runs the existing mixed-traffic scenario for CyberSentry's
"Heavy Network Environment" tab, as a SEPARATE PROCESS.

  python environment_runner.py --intensity Low|Medium|High

* Uses the existing simulator unchanged (cybersentry_sim.scenarios.ScenarioRunner, lab_server,
  safety limits). Imports no CyberSentry code.
* Target is fixed to this PC (127.0.0.1); there is no option to change it.
* stdout carries one JSON object per line: {"type": "status"|"log"|"final"|"error", ...}
  Status is printed about once a second.
* Stops cleanly (and still writes its run log and ground truth) when it reads "stop" on stdin
  or when stdin is closed (e.g. CyberSentry exits).
* Ground truth stays in Live_simulation/logs; it is never sent to the detector.
"""
import argparse
import json
import sys
import threading
import time
from dataclasses import asdict

from cybersentry_sim import engine, lab_server, scenarios

TARGET = "127.0.0.1"


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--intensity", choices=["Low", "Medium", "High"], required=True)
    a = ap.parse_args(argv)

    plan = scenarios.plan(a.intensity)
    events_planned = len(plan["events"])
    lab = lab_server.LabServer("127.0.0.1", log=lambda m: emit({"type": "log", "line": str(m)}))
    try:
        ports = lab.start()
        runner = scenarios.ScenarioRunner(on_log=lambda line: emit({"type": "log", "line": line}))
        result = runner.start(TARGET, intensity=a.intensity, lab_ports=ports)
    except Exception as exc:
        emit({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
        lab.stop()
        return 1

    stop_requested = threading.Event()

    def watch_stdin():
        try:
            for line in sys.stdin:
                if line.strip().lower() == "stop":
                    break
        except Exception:
            pass
        stop_requested.set()          # "stop" received, or stdin closed (parent gone)
        runner.stop()

    threading.Thread(target=watch_stdin, daemon=True).start()
    t0 = time.monotonic()
    try:
        while not runner.wait(1.0):
            emit({"type": "status", "state": "stopping" if stop_requested.is_set() else "running",
                  "intensity": a.intensity, "target": TARGET, "elapsed_s": round(time.monotonic() - t0, 1),
                  "duration_s": plan["duration_s"], "stats": asdict(runner.live_stats()),
                  "events_done": len(runner.timeline), "events_planned": events_planned,
                  "flows": len(result.flows), "suspicious_source": result.params.get("suspicious_source")})
    except KeyboardInterrupt:
        runner.stop()
        runner.wait(15)
    finally:
        lab.stop()
    log_path, gt_path = engine.export_run(result)
    emit({"type": "final", "status": result.status, "intensity": a.intensity, "target": TARGET,
          "elapsed_s": round(time.monotonic() - t0, 1), "duration_s": plan["duration_s"],
          "stats": asdict(result.stats), "events_done": len(runner.timeline), "events_planned": events_planned,
          "flows": len(result.flows), "log": log_path, "ground_truth": gt_path})
    return 0 if result.status in ("completed", "stopped") else 1


if __name__ == "__main__":
    sys.exit(main())
