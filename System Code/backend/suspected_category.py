"""
suspected_category.py - Stage 1 suspected behaviour category for CONFIRMED alerts (post-detection).

Layering (SPECIFIC_ATTACK_CLASSIFICATION_FEASIBILITY_REPORT.md, section 4.2):
  1. Anomaly detection   MAD-GAN decides per flow (unchanged; nothing here is called before that decision).
  2. Suspected category  this module: reads the evidence of an incident that the alert aggregator has
                         ALREADY confirmed and names the most likely behaviour, prefixed "Possible", with an
                         evidence strength and the observations behind it. It never changes a decision, an
                         alert, a score or any metric.
  3. Ground truth        only in the TON_IoT replay (its own "Ground truth" column); never produced here.

Safeguards (approved 2026-11-27):
  * every category needs the explicit evidence listed in RULES below; otherwise "Unclassified Anomaly";
  * suspected behaviours are always "Possible ..."; never presented as a confirmed attack;
  * not implemented, by design: Backdoor, Botnet, Ransomware, XSS, Injection, MITM;
  * brute force: CyberSentry captures packet headers only, so authentication results are NOT observed;
    the category rests on session patterns to authentication-service ports and says so.

Thresholds are presentation heuristics (documented, unit-tested, not validated on labelled live data).
"""

from alert_text import MODEL_SCOPE_NOTE, UNCLASSIFIED_TYPE

STRONG, MODERATE, WEAK, NONE = "Strong", "Moderate", "Weak", "Insufficient"

# Well-known authentication / remote-login service ports (generic web ports 80/443 are deliberately absent:
# ordinary web traffic is too common to suggest password guessing from headers alone).
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
              445: "SMB", 465: "SMTPS", 587: "SMTP submission", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
              3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC"}

# Rule thresholds (per incident, over the alert window)
SCAN_MIN_PORTS = 10
SCAN_MIN_FAIL_RATIO = 0.6
SCAN_MIN_PORT_SPREAD = 0.3        # distinct ports / attempts: a scan touches a new port with most attempts
FLOOD_MIN_RATE = 300.0            # connections per minute (5/s)
FLOOD_MIN_CONNECTIONS = 50
FLOOD_MIN_SPAN_S = 5.0
DDOS_MIN_SOURCES = 3
DDOS_MIN_SOURCE_RATE = 60.0       # per source, connections per minute
DDOS_MIN_TOTAL_RATE = 300.0       # all sources together
BRUTE_MIN_SESSIONS = 10
BRUTE_MIN_RATE = 6.0              # sessions per minute
BRUTE_MIN_COMPLETED = 0.6         # share of sessions the service answered
REPEAT_MIN_FAILED = 3
REPEAT_MIN_FAIL_RATIO = 0.6
VOLUME_MIN_BYTES = 1_000_000      # one connection

SUSPECT_NOTE = "Suspected category from observed traffic behaviour, not a confirmed attack. " + MODEL_SCOPE_NOTE
NOT_IMPLEMENTED = ("Backdoor", "Botnet", "Ransomware", "XSS", "Injection", "MITM")


def _stats(inc):
    """Measured values of one incident (read-only)."""
    e = inc.evidence()
    flows = list(inc.flows)
    conns = {}
    for f in flows:
        conns[f.conn_id or id(f)] = f
    conn_list = list(conns.values())
    n = max(e["anomalous_flows"], 1)
    span = max(inc.last - inc.first, 0.0)
    answered = sum(1 for f in conn_list if f.dst_pkts > 0 and f.conn_state not in ("REJ", "S0", "RSTOS0"))
    durations = sorted(f.duration for f in conn_list) or [0.0]
    return {
        "n": e["anomalous_flows"], "ports": e["distinct_dst_ports"], "port_list": e["ports"],
        "refused": e["refused"], "unanswered": e["unanswered"],
        "failed": e["refused"] + e["unanswered"], "fail_ratio": (e["refused"] + e["unanswered"]) / n,
        "rate": e["flows_per_min"] or 0.0, "span": span,
        "answered_ratio": answered / max(len(conn_list), 1),
        "median_duration": durations[len(durations) // 2],
        "max_flow_bytes": max((f.total_bytes for f in flows), default=0.0),
        "src": inc.src_ip, "dst": inc.dst_ip,
        "proto": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(inc.proto, f"IP proto {inc.proto}"),
    }


def _flood_sources(inc, incidents, window_s):
    """Other confirmed incidents from DIFFERENT sources against the same destination and protocol, active in
    the same window, each with a sustained connection rate (read-only view over the aggregator's incidents)."""
    sources = {}
    for other in incidents or ():
        if other.dst_ip != inc.dst_ip or other.proto != inc.proto or not other.confirmed:
            continue
        if abs(other.last - inc.last) > window_s:
            continue
        rate = other.evidence()["flows_per_min"] or 0.0
        if rate >= DDOS_MIN_SOURCE_RATE:
            sources[other.src_ip] = max(rate, sources.get(other.src_ip, 0.0))
    return sources


def _result(category, strength, observations):
    return {"category": category, "strength": strength,
            "explanation": f"{observations} {SUSPECT_NOTE}" if category != UNCLASSIFIED_TYPE else observations}


def categorize(inc, incidents=None, window_s=60.0):
    """{'category', 'strength', 'explanation'} for a confirmed incident. 'incidents' (optional) is the
    aggregator's current incidents, used only for the multi-source (distributed flood) view."""
    s = _stats(inc)
    within = f" within {s['span']:.0f} s" if s["span"] >= 1 else ""
    ports = ", ".join(str(p) for p in s["port_list"]) + ("..." if s["ports"] > len(s["port_list"]) else "")

    # 1. Possible Port Scanning: many ports, mostly failed, spread across ports (not a flood on a few ports)
    spread = s["ports"] / max(s["n"], 1)
    if s["ports"] >= SCAN_MIN_PORTS and s["fail_ratio"] >= SCAN_MIN_FAIL_RATIO and spread >= SCAN_MIN_PORT_SPREAD:
        strength = STRONG if s["ports"] >= 50 and s["fail_ratio"] >= 0.8 else MODERATE
        return _result("Possible Port Scanning", strength,
                       f"Observed: {s['n']} {s['proto']} connection attempts from {s['src']} to {s['ports']} different "
                       f"ports on {s['dst']}{within}; {s['refused']} refused and {s['unanswered']} unanswered "
                       f"({s['fail_ratio']:.0%} failed), about one new port per {1 / spread:.1f} attempts.")

    # 2. Possible DDoS: several sources, each with a sustained rate, against the same destination. This alert's
    #    own source must itself show the sustained rate (a minor participant is not labelled from its peers).
    sources = _flood_sources(inc, incidents, window_s)
    if s["rate"] >= DDOS_MIN_SOURCE_RATE:
        sources[s["src"]] = max(s["rate"], sources.get(s["src"], 0.0))
    if (s["rate"] >= DDOS_MIN_SOURCE_RATE and len(sources) >= DDOS_MIN_SOURCES
            and sum(sources.values()) >= DDOS_MIN_TOTAL_RATE):
        return _result("Possible DDoS", MODERATE,
                       f"Observed: {len(sources)} sources ({', '.join(sorted(sources))}) sent anomalous {s['proto']} "
                       f"connections to {s['dst']} in the same window, together about {sum(sources.values()):.0f} "
                       f"connections per minute (this source: {s['rate']:.0f}/min to port(s) {ports}). Several busy "
                       f"clients, NAT or a proxy can look the same.")

    # 3. Possible Brute Force: repeated, answered, short sessions to an authentication-service port
    auth = [p for p in s["port_list"] if p in AUTH_PORTS]
    if (auth and s["ports"] <= 3 and s["n"] >= BRUTE_MIN_SESSIONS and s["rate"] >= BRUTE_MIN_RATE
            and s["answered_ratio"] >= BRUTE_MIN_COMPLETED):
        svc = ", ".join(f"{p}/{AUTH_PORTS[p]}" for p in auth)
        return _result("Possible Brute Force", WEAK,
                       f"Observed: {s['n']} short sessions from {s['src']} to authentication service {svc} on "
                       f"{s['dst']}{within} (about {s['rate']:.0f} per minute, {s['answered_ratio']:.0%} answered, "
                       f"median duration {s['median_duration']:.1f} s). Login results are NOT observed: CyberSentry "
                       f"captures packet headers only, so failed authentication cannot be confirmed.")

    # 4. Possible DoS: one source, sustained high connection rate to few ports
    if (s["rate"] >= FLOOD_MIN_RATE and s["n"] >= FLOOD_MIN_CONNECTIONS and s["span"] >= FLOOD_MIN_SPAN_S
            and spread < SCAN_MIN_PORT_SPREAD):
        return _result("Possible DoS", MODERATE,
                       f"Observed: {s['n']} {s['proto']} connections from one source ({s['src']}) to {s['dst']} "
                       f"port(s) {ports}{within}, about {s['rate']:.0f} per minute; {s['fail_ratio']:.0%} refused or "
                       f"unanswered. A sustained flood from a single source; a busy legitimate client can look similar.")

    # 5. Suspicious Connection Activity: repeated refused / unanswered attempts to the same service(s)
    if s["failed"] >= REPEAT_MIN_FAILED and s["fail_ratio"] >= REPEAT_MIN_FAIL_RATIO:
        return _result("Suspicious Connection Activity", MODERATE,
                       f"Observed: {s['n']} {s['proto']} connection attempts from {s['src']} to {s['dst']} port(s) "
                       f"{ports}{within}; {s['refused']} refused and {s['unanswered']} unanswered. Repeated failed "
                       f"attempts to the same service are uncommon in normal traffic.")

    # 6. Unusual Traffic Volume: a single large connection
    if s["max_flow_bytes"] >= VOLUME_MIN_BYTES:
        return _result("Unusual Traffic Volume", MODERATE,
                       f"Observed: a {s['proto']} connection from {s['src']} to {s['dst']} port(s) {ports} moved "
                       f"{s['max_flow_bytes'] / 1_048_576:.1f} MB.")

    # 7. Not enough evidence for any category
    return _result(UNCLASSIFIED_TYPE, NONE,
                   f"{s['n']} {s['proto']} connection(s) from {s['src']} to {s['dst']} port(s) {ports}{within} "
                   f"deviated from the traffic patterns MAD-GAN learned as normal. The observed evidence (ports, "
                   f"failed attempts, rate, sources, volume) does not meet any category's minimum, so no suspected "
                   f"category is assigned.")
