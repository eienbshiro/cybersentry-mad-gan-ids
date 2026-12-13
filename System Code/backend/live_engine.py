"""
live_engine.py - redesigned live detection pipeline ("v2").

Drop-in alternative to live_sniffer_ids.LiveNetworkIDS (same public interface:
packet_callback, start_sniffing, interface, detector.pipeline). Selected through
live_ids_factory.create_live_ids(); the original pipeline stays available ("v1").

  capture (scapy, caller's thread)   parse IP/TCP/UDP/ICMP headers, enqueue      cheap, never blocks
     | packet queue (bounded; overflow counted, never silent)
  flow worker                        FlowTracker: build connections, finish on RST/FIN/idle/active timeout
     | flow queue (bounded; producer waits, then counts a drop)
  inference worker                   batches of finished flows -> MAD-GAN (same model/preprocessing)
                                     decision = anomaly score > TRAINED threshold (no live calibration)
  aggregation                        AlertAggregator: deduplicated alerts per (src, dst, proto)
  delivery                           data_store rows (per-flow model decisions), data_store.alerts,
                                     ui_callback payloads, data_store.live_metrics, on-disk flow log

Every finished flow is scored exactly once, whatever its packet count: the model was trained on
finished TON_IoT connections, including 1- and 2-packet ones, so short finished flows are valid
model inputs (unlike the in-progress partial flows the original 5-packet minimum guarded against).
"""
import csv
import datetime
import os
import queue
import sys
import threading
import time

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
SYSTEM_CODE = os.path.dirname(BACKEND_DIR)
for _p in (SYSTEM_CODE, BACKEND_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from alert_aggregator import AlertAggregator, FlowDecision  # noqa: E402
from suspected_category import categorize  # noqa: E402  (post-detection display only)
from alert_text import UNCLASSIFIED_STRENGTH, UNCLASSIFIED_TYPE  # noqa: E402
from flow_tracker import FlowTracker, parse_scapy  # noqa: E402
try:   # source-device MAC for display only (never used by detection)
    from device_attribution import attribution as mac_attribution, local_ip_macs  # noqa: E402
except ImportError:  # pragma: no cover
    mac_attribution = None

DEFAULT_SETTINGS = {
    "packet_queue": 50000,
    "flow_queue": 20000,
    "batch_max": 256,
    "batch_wait_s": 0.2,
    "tcp_idle_s": 10.0, "udp_idle_s": 10.0, "icmp_idle_s": 5.0, "fin_grace_s": 1.0, "active_timeout_s": 120.0,
    "alert_window_s": 60.0, "alert_min_flows": 3, "alert_volume_bytes": 1_000_000,
    "flow_log_dir": os.path.join(SYSTEM_CODE, "data", "live_logs"),
}


def _load_detector(model_dir):
    try:
        from frontend.live_detector import MADGANLiveDetector
    except ImportError:
        from live_detector import MADGANLiveDetector
    return MADGANLiveDetector(model_dir=model_dir)


def _default_store():
    try:
        from backend.data_manager import data_store
    except ImportError:
        from data_manager import data_store
    return data_store


class _Stat:
    __slots__ = ("n", "total", "max")

    def __init__(self):
        self.n, self.total, self.max = 0, 0.0, 0.0

    def add(self, v):
        self.n += 1
        self.total += v
        self.max = max(self.max, v)

    def as_dict(self):
        return {"n": self.n, "mean": round(self.total / self.n, 4) if self.n else None, "max": round(self.max, 4)}


class LiveMetrics:
    COUNTERS = ("packets_captured", "packets_ignored_paused", "packets_non_ip", "packets_dropped_queue_full",
                "packets_processed", "flows_submitted", "flows_dropped_queue_full", "flows_scored",
                "flows_rejected_error", "inference_batches", "anomalous_decisions", "normal_decisions",
                "alerts_confirmed", "alert_updates_pattern_changed", "duplicate_alerts_suppressed",
                "pending_below_min_flows",
                "store_rows_written", "alerts_written", "flow_log_rows")

    def __init__(self):
        self.lock = threading.Lock()
        self.c = {k: 0 for k in self.COUNTERS}
        self.t = {k: _Stat() for k in ("packet_queue_wait_s", "flow_finalize_wait_s", "flow_queue_wait_s",
                                       "inference_per_flow_s", "decision_latency_s")}
        self.started = time.time()

    def inc(self, key, n=1):
        with self.lock:
            self.c[key] += n

    def time(self, key, v):
        with self.lock:
            self.t[key].add(v)

    def snapshot(self, extra=None):
        with self.lock:
            d = dict(self.c)
            d.update({k: s.as_dict() for k, s in self.t.items()})
        up = max(time.time() - self.started, 1e-6)
        d["uptime_s"] = round(up, 1)
        d["packets_per_s"] = round(d["packets_processed"] / up, 2)
        d["flows_per_s"] = round(d["flows_scored"] / up, 2)
        if extra:
            d.update(extra)
        return d


class LiveNetworkIDSv2:
    PIPELINE = "v2"

    def __init__(self, interface=None, ui_callback=None, model_dir=None, controller=None, data_store=None,
                 settings=None, model_label="original"):
        self.interface = interface
        self.ui_callback = ui_callback
        self.controller = controller
        self.data_store = data_store if data_store is not None else _default_store()
        self.settings = dict(DEFAULT_SETTINGS, **(settings or {}))
        self.model_label = model_label
        print("[*] Loading MAD-GAN pipeline (live pipeline v2)...")
        self.detector = _load_detector(model_dir)
        self.pipeline = self.detector.pipeline
        s = self.settings
        self.tracker = FlowTracker(s["tcp_idle_s"], s["udp_idle_s"], s["icmp_idle_s"], s["fin_grace_s"],
                                   s["active_timeout_s"])
        self.aggregator = AlertAggregator(s["alert_window_s"], s["alert_min_flows"], s["alert_volume_bytes"])
        self.metrics = LiveMetrics()
        self.packet_q = queue.Queue(maxsize=s["packet_queue"])
        self.flow_q = queue.Queue(maxsize=s["flow_queue"])
        self._stop = threading.Event()
        self._log_lock = threading.Lock()
        self._log_path = None
        if not hasattr(self.data_store, "alerts"):
            self.data_store.alerts = []
        self._threads = [threading.Thread(target=self._flow_worker, daemon=True, name="cs-flow-worker"),
                         threading.Thread(target=self._inference_worker, daemon=True, name="cs-inference-worker"),
                         threading.Thread(target=self._metrics_worker, daemon=True, name="cs-metrics")]
        for t in self._threads:
            t.start()
        if mac_attribution is not None:
            mac_attribution.set_local(local_ip_macs())     # this PC's own addresses, labelled "(this PC)"
        print(f"[+] Live pipeline v2 ready (model '{model_label}', trained threshold {self.pipeline.threshold:.6f})")

    # ------------------------------------------------------------ capture
    def _state(self):
        return self.controller.get_state() if self.controller is not None else "ON"

    def packet_callback(self, packet):
        """Called by scapy (or the app's own sniff loop) for every packet: parse + enqueue only."""
        self.metrics.inc("packets_captured")
        if self._state() == "PAUSED":
            self.metrics.inc("packets_ignored_paused")
            return
        info = parse_scapy(packet)
        if info is None:
            self.metrics.inc("packets_non_ip")
            return
        if mac_attribution is not None:
            # display-only device attribution: (source IP, source MAC) of the captured Ethernet frame
            try:
                if packet.haslayer("Ether"):
                    mac_attribution.observe(packet["IP"].src, packet["Ether"].src)
            except Exception:
                pass
        try:
            self.packet_q.put_nowait((info, time.time()))
        except queue.Full:
            self.metrics.inc("packets_dropped_queue_full")

    def start_sniffing(self):
        """Blocking capture loop (as in v1), in 1 s slices so Off is noticed without waiting for a packet."""
        from scapy.all import sniff
        if self.controller is not None:
            self.controller.set_state("ON")
        print(f"[*] Live pipeline v2 capturing on: {self.interface or 'default'}")
        while self._state() != "OFF" and not self._stop.is_set():
            sniff(iface=self.interface, filter="ip", prn=self.packet_callback, store=False, timeout=1.0)
        self.finish_pending()
        print("[*] Live capture stopped (pending flows finished and scored).")

    def finish_pending(self, timeout=60.0):
        """Finish every open flow and wait until queued work is scored. Returns True when nothing is left."""
        end = time.time() + timeout
        while not self.packet_q.empty() and time.time() < end:
            time.sleep(0.05)
        for f in self.tracker.flush():
            self._submit(f)
        while (not self.flow_q.empty() or getattr(self, "_busy", False)) and time.time() < end:
            time.sleep(0.05)
        return self.packet_q.empty() and self.flow_q.empty()

    def shutdown(self):
        self.finish_pending()
        self._stop.set()

    # ------------------------------------------------------------ flow worker
    def _submit(self, flow):
        try:
            self.flow_q.put((flow, time.time()), timeout=2.0)
            self.metrics.inc("flows_submitted")
        except queue.Full:
            self.metrics.inc("flows_dropped_queue_full")

    def _flow_worker(self):
        last_sweep = time.time()
        while not self._stop.is_set():
            try:
                info, t_enq = self.packet_q.get(timeout=0.25)
            except queue.Empty:
                info = None
            if info is not None:
                self.metrics.time("packet_queue_wait_s", max(0.0, time.time() - t_enq))
                self.metrics.inc("packets_processed")
                for f in self.tracker.update(info):
                    self._submit(f)
            now = time.time()
            if now - last_sweep >= 0.5:
                last_sweep = now
                for f in self.tracker.sweep(now):
                    self._submit(f)

    # ------------------------------------------------------------ inference worker
    def _inference_worker(self):
        s = self.settings
        while not self._stop.is_set():
            batch = []
            try:
                batch.append(self.flow_q.get(timeout=0.25))
            except queue.Empty:
                self.aggregator.expire()
                continue
            self._busy = True
            deadline = time.time() + s["batch_wait_s"]
            while len(batch) < s["batch_max"] and time.time() < deadline:
                try:
                    batch.append(self.flow_q.get(timeout=max(0.0, deadline - time.time())))
                except queue.Empty:
                    break
            try:
                self._score(batch)
            except Exception as exc:          # reported, never silent
                self.metrics.inc("flows_rejected_error", len(batch))
                print(f"[!] v2 inference error: {exc}")
            finally:
                self._busy = False

    def _score(self, batch):
        t0 = time.time()
        for f, t_sub in batch:
            self.metrics.time("flow_queue_wait_s", t0 - t_sub)
            self.metrics.time("flow_finalize_wait_s", max(0.0, t_sub - f.last))
        results = self.pipeline.predict([f.vector() for f, _ in batch])
        per_flow = (time.time() - t0) / len(batch)
        self.metrics.inc("inference_batches")
        for (f, _), r in zip(batch, results):
            self.metrics.time("inference_per_flow_s", per_flow)
            self.metrics.inc("flows_scored")
            self._decide(f, r)

    # ------------------------------------------------------------ decision + delivery
    def _decide(self, f, r):
        now = time.time()
        feats = f.features()
        d = FlowDecision(now, f.orig_ip, f.orig_port, f.resp_ip, f.resp_port, f.proto, f.conn_state(),
                         f.end_reason, f.src_pkts, f.dst_pkts, feats["total_bytes"], feats["duration"],
                         float(r["anomaly_score"]), float(r["reconstruction_error"]), float(r["dr_score"]),
                         float(r["model_threshold"]), bool(r["model_is_anomaly"]), f.conn_id, f.segment)
        self.metrics.inc("anomalous_decisions" if d.model_anomaly else "normal_decisions")
        inc, new_alert = self.aggregator.add(d, now)
        if inc is not None and inc.confirmed and not new_alert:
            self.metrics.inc("duplicate_alerts_suppressed")
        elif inc is not None and not inc.confirmed:
            self.metrics.inc("pending_below_min_flows")
        ts = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(f.proto, str(f.proto))
        alert = None
        escalated = False
        if new_alert:
            name, cause, action = inc.describe()
            behaviour, _ = inc.classify()              # display text from the same evidence
            cat = self._categorize(inc)                # suspected category, AFTER the alert decision above
            ev = inc.evidence()
            alert = {"id": inc.id, "timestamp": ts, "first_seen": ts, "src_ip": inc.src_ip, "dst_ip": inc.dst_ip,
                     "proto": proto, "anomaly_type": cat["category"], "evidence_strength": cat["strength"],
                     "anomaly_name": name, "explanation": cat["explanation"], "behaviour_type": behaviour,
                     "cause": cause, "suggested_action": action,
                     "dr_score": ev["max_dr"],      # severity bands are applied by each UI (its own legend)
                     "anomaly_score": ev["max_score"], "threshold": d.threshold,
                     "anomalous_flows": inc.total_anomalous, "model": self.model_label, "pipeline": "v2"}
            inc.alert = alert
            self.metrics.inc("alerts_confirmed")
            self.data_store.alerts.insert(0, alert)
            del self.data_store.alerts[200:]
            self.metrics.inc("alerts_written")
        elif inc is not None and inc.confirmed and inc.alert is not None:
            # same incident: keep the alert current; a changed pattern is delivered once as an update
            name, cause, action = inc.describe()
            behaviour, _ = inc.classify()
            cat = self._categorize(inc)
            ev = inc.evidence()
            escalated = name != inc.alert["anomaly_name"]
            inc.alert.update({"timestamp": ts, "anomaly_type": cat["category"], "evidence_strength": cat["strength"],
                              "anomaly_name": name, "explanation": cat["explanation"], "behaviour_type": behaviour,
                              "cause": cause, "suggested_action": action,
                              "dr_score": max(inc.alert["dr_score"], ev["max_dr"]),
                              "anomaly_score": max(inc.alert["anomaly_score"], ev["max_score"]),
                              "anomalous_flows": inc.total_anomalous})
            if escalated:
                alert = inc.alert
                self.metrics.inc("alert_updates_pattern_changed")
        if inc is not None and inc.alert is not None:
            # source-device MAC of the alert's source IP (display only; "Unavailable" when not reliable)
            inc.alert["src_mac"] = (mac_attribution.describe(inc.src_ip) if mac_attribution is not None
                                    else "Unavailable")
        if alert is not None:
            self._log_alert(alert, "update" if escalated else "confirmed")
        incident_txt = ""
        if inc is not None:
            incident_txt = f" | incident #{inc.id} {'ALERT' if inc.confirmed else 'pending'}"
        self.data_store.add_packet_result(
            timestamp=ts, classification="ANOMALY" if d.model_anomaly else "NORMAL", dr_score=d.dr_score,
            log_entry=(f"Flow: {f.orig_ip}:{f.orig_port} <-> {f.resp_ip}:{f.resp_port} (Proto: {f.proto}) | "
                       f"v2 {f.conn_state()} {f.end_reason} pkts {f.src_pkts}/{f.dst_pkts} | "
                       f"score {d.anomaly_score:.4f} vs {d.threshold:.4f} | Model={'ANOMALY' if d.model_anomaly else 'NORMAL'}"
                       f"{incident_txt}"))
        self.metrics.inc("store_rows_written")
        self.metrics.time("decision_latency_s", time.time() - f.last)
        self._log(ts, f, d, inc, new_alert)
        if self.ui_callback:
            result = dict(r)
            result.update({"pipeline": "v2", "model_label": self.model_label,
                           "is_anomaly": d.model_anomaly, "model_is_anomaly": d.model_anomaly,
                           "alert_confirmed": bool(new_alert or escalated), "alert_update": escalated,
                           "incident_id": inc.id if inc else None,
                           "decision_time": ts,   # recorded event time (same as the flow log), display/export only
                           "conn_state": f.conn_state(), "end_reason": f.end_reason})
            if alert:
                result.update({k: alert[k] for k in ("anomaly_type", "evidence_strength", "anomaly_name",
                                                     "explanation", "cause", "suggested_action")})
                result["alert_dr_score"] = alert["dr_score"]
                result["alert_anomaly_score"] = alert["anomaly_score"]   # display: severity of the alert
            try:
                self.ui_callback({"src_ip": f.orig_ip, "dst_ip": f.resp_ip, "proto": f.proto, "result": result})
            except Exception as exc:
                print(f"[!] ui_callback error: {exc}")

    def _categorize(self, inc):
        """Suspected category (backend/suspected_category.py) for an already-confirmed incident.
        Display only: a failure here falls back to the unclassified label and never affects detection."""
        try:
            return categorize(inc, list(self.aggregator.incidents.values()), self.aggregator.window_s)
        except Exception as exc:
            print(f"[!] suspected category skipped: {exc}")
            return {"category": UNCLASSIFIED_TYPE, "strength": UNCLASSIFIED_STRENGTH,
                    "explanation": "No suspected category could be determined for this alert."}

    def _log_alert(self, alert, event):
        """Every confirmed alert and pattern update, on disk next to the flow log."""
        try:
            with self._log_lock:
                os.makedirs(self.settings["flow_log_dir"], exist_ok=True)
                if getattr(self, "_alert_path", None) is None:
                    self._alert_path = os.path.join(self.settings["flow_log_dir"],
                                                    f"live_alerts_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv")
                    with open(self._alert_path, "w", newline="", encoding="utf-8") as fh:
                        csv.writer(fh).writerow(["event", "id", "timestamp", "first_seen", "src_ip", "dst_ip", "proto",
                                                 "anomaly_name", "dr_score", "anomaly_score", "threshold",
                                                 "anomalous_flows", "model", "cause", "suggested_action"])
                with open(self._alert_path, "a", newline="", encoding="utf-8") as fh:
                    csv.writer(fh).writerow([event] + [alert[k] for k in (
                        "id", "timestamp", "first_seen", "src_ip", "dst_ip", "proto", "anomaly_name", "dr_score",
                        "anomaly_score", "threshold", "anomalous_flows", "model", "cause", "suggested_action")])
        except OSError as exc:
            print(f"[!] alert log error: {exc}")

    def _log(self, ts, f, d, inc, new_alert):
        """Every scored flow, permanently (the in-memory dashboard store keeps only recent rows)."""
        try:
            with self._log_lock:
                if self._log_path is None:
                    os.makedirs(self.settings["flow_log_dir"], exist_ok=True)
                    self._log_path = os.path.join(self.settings["flow_log_dir"],
                                                  f"live_flows_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv")
                    with open(self._log_path, "w", newline="", encoding="utf-8") as fh:
                        csv.writer(fh).writerow(["time", "src_ip", "src_port", "dst_ip", "dst_port", "proto",
                                                 "conn_state", "end_reason", "src_pkts", "dst_pkts", "total_bytes",
                                                 "duration", "anomaly_score", "threshold", "dr_score",
                                                 "model_decision", "incident", "alert_confirmed_now", "model",
                                                 "conn_id", "segment"])
                with open(self._log_path, "a", newline="", encoding="utf-8") as fh:
                    csv.writer(fh).writerow([ts, f.orig_ip, f.orig_port, f.resp_ip, f.resp_port, f.proto,
                                             f.conn_state(), f.end_reason, f.src_pkts, f.dst_pkts,
                                             d.total_bytes, round(d.duration, 6), round(d.anomaly_score, 6),
                                             round(d.threshold, 6), round(d.dr_score, 6),
                                             "ANOMALY" if d.model_anomaly else "NORMAL",
                                             inc.id if inc else "", int(bool(new_alert)), self.model_label,
                                             f.conn_id, f.segment])
            self.metrics.inc("flow_log_rows")
        except OSError as exc:
            print(f"[!] flow log error: {exc}")

    # ------------------------------------------------------------ metrics
    def metrics_snapshot(self):
        return self.metrics.snapshot({
            "pipeline": "v2", "model": self.model_label, "interface": self.interface,
            "packet_queue_depth": self.packet_q.qsize(), "flow_queue_depth": self.flow_q.qsize(),
            "active_flows": self.tracker.active_count(), "tracker": dict(self.tracker.stats),
            "data_store_rows_retained": len(getattr(self.data_store, "logs", [])),
            "flow_log": self._log_path, "alert_log": getattr(self, "_alert_path", None)})

    def _metrics_worker(self):
        while not self._stop.is_set():
            try:
                self.data_store.live_metrics = self.metrics_snapshot()
            except Exception:
                pass
            time.sleep(1.0)
