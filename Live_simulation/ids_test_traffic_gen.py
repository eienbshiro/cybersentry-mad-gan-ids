"""
ids_test_traffic_gen.py - command-line front end of the CyberSentry Live Simulation.

Refined version of the original script (kept unchanged in original/ids_test_traffic_gen.original.py).
The original pattern names still work: port_scan, burst, bigxfer, baseline.

Examples (from the Live_simulation folder):
  python ids_test_traffic_gen.py --list
  python ids_test_traffic_gen.py --target 127.0.0.1 --profile tcp_port_scan --set port_end=150
  python ids_test_traffic_gen.py --target 127.0.0.1 --pattern burst
  python ids_test_traffic_gen.py --target 192.168.0.50 --authorized --profile normal_web_browsing

Safety: loopback targets always; private lab targets only if on config/allowlist.json AND --authorized;
public targets never. All parameters are capped (see cybersentry_sim/safety.py). Ctrl+C stops at once.
With a loopback target the lab services are started automatically on this PC.
"""
import argparse
import sys
import time

from cybersentry_sim import engine, lab_server, profiles, safety


def parse_set(items):
    out = {}
    for item in items or []:
        k, _, v = item.partition("=")
        out[k.strip()] = v.strip() if not v.strip().replace(".", "", 1).isdigit() else float(v)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", help="IPv4 of the lab target (127.0.0.1 = this PC)")
    ap.add_argument("--profile", help="profile id (see --list)")
    ap.add_argument("--pattern", choices=sorted(profiles.LEGACY), help="original pattern names (aliases)")
    ap.add_argument("--set", nargs="*", metavar="NAME=VALUE", help="profile parameters, e.g. requests=50")
    ap.add_argument("--authorized", action="store_true", help="confirm you are authorized to test a private target")
    ap.add_argument("--lab-ports", help="for a remote lab target: http=80,ftp=21,dns=53,sink=18054,tcp=18090")
    ap.add_argument("--list", action="store_true", help="list profiles and exit")
    ap.add_argument("--mixed", choices=["Low", "Medium", "High"], help="run the mixed-traffic demonstration")
    ap.add_argument("--duration", type=float, help="--mixed: scenario duration in seconds")
    a = ap.parse_args(argv)

    if a.mixed:
        from cybersentry_sim import scenarios
        if not a.target:
            ap.error("--target is required")
        target = safety.validate_target(a.target, authorized=a.authorized)
        lab = lab_server.LabServer("127.0.0.1") if target.startswith("127.") else None
        ports = lab.start() if lab else {k: v[0] for k, v in lab_server.PORT_PLAN.items()}
        runner = scenarios.ScenarioRunner(on_log=print)
        result = runner.start(target, intensity=a.mixed, duration_s=a.duration, lab_ports=ports,
                              authorized=a.authorized)
        try:
            while not runner.wait(0.5):
                pass
        except KeyboardInterrupt:
            runner.stop()
            runner.wait(15)
        finally:
            if lab:
                lab.stop()
        j, c = engine.export_run(result)
        print(f"[+] log: {j}\n[+] ground-truth flows: {c}")
        return 0 if result.status in ("completed", "stopped") else 1

    if a.list:
        for cat in profiles.CATEGORIES:
            print(f"\n{cat}")
            for p in profiles.PROFILES:
                if p.category == cat:
                    print(f"  {p.id:22s} [{p.label:11s} TON:{p.ton_type:9s}] {p.name}")
        print("\nNot implemented:", ", ".join(profiles.NOT_IMPLEMENTED))
        return 0
    pid = profiles.LEGACY.get(a.pattern) if a.pattern else a.profile
    if not (a.target and pid in profiles.BY_ID):
        ap.error("--target and a valid --profile/--pattern are required (see --list)")
    target = safety.validate_target(a.target, authorized=a.authorized)

    lab = None
    if target.startswith("127."):
        lab = lab_server.LabServer("127.0.0.1")
        ports = lab.start()
    elif a.lab_ports:
        ports = {k: int(v) for k, v in (kv.split("=") for kv in a.lab_ports.split(","))}
    else:
        ports = {k: v[0] for k, v in lab_server.PORT_PLAN.items()}
        print("[!] assuming the remote lab target runs the lab services on their preferred ports", ports)

    eng = engine.SimulationEngine(on_log=print)
    result = eng.start(profiles.BY_ID[pid], target, parse_set(a.set), lab_ports=ports, authorized=a.authorized)
    try:
        while not eng.wait(0.3):
            pass
    except KeyboardInterrupt:
        print("Stopping...")
        eng.stop()
        eng.wait(5)
    finally:
        if lab:
            lab.stop()
    j, c = engine.export_run(result)
    print(f"[+] log: {j}\n[+] ground-truth flows: {c}")
    return 0 if result.status in ("completed", "stopped", "limit-reached") else 1


if __name__ == "__main__":
    sys.exit(main())
