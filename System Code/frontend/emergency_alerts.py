"""
emergency_alerts.py - audio-visual notification of newly confirmed alerts, by urgency (2026-12-10).

Notification layer only. Flow:
    detection -> incident/alert (live_engine) -> urgency (alert_urgency.py) -> THIS MODULE
It is handed alerts that the existing pipeline already confirmed, reads their urgency with
alert_urgency.urgency_level(), and never decides whether traffic is anomalous, never changes or
removes an alert, and never blocks the Tk main thread, capture or inference.

Per urgency level
    Critical  emergency siren (alternating tones) + strong red border flash with banner + spoken
              "Emergency! Critical anomaly detected! Immediate attention required!"
    High      three strong beeps + orange border flash with banner + spoken
              "Warning! Warning! High anomaly detected!"
    Medium    two-tone notification + short yellow border highlight
    Low       the existing mild chime (alert_sound.py's wav), normal dashboard indicator only

Rules
  * one notification per alert (keyed by alert id + first-seen time); pattern updates of the same
    incident never notify again; alerts already present when monitoring starts are not announced;
  * every new alert gets its sound; the cooldown (setting, default 15 s) only holds back repeated
    flashes and spoken warnings for High/Medium/Low (Critical always gets all three);
  * Live detection results alarm (detection_alarm): when that panel shows a newly detected anomaly, a
    repeating alarm sounds for 3.2 s and the panel blinks red; it restarts at most once per
    detection_alarm_gap_s after it ends, so a sustained attack repeats it rather than sounding nonstop;
  * one sound and one spoken warning at a time; a Critical announcement stops a High one in progress;
    a High one never interrupts a Critical one;
  * flashing stops by itself after a few seconds; one flash at a time;
  * every failure (no audio device, speech engine missing) is caught; monitoring continues.

Local only: winsound tones (standard library) and Windows' built-in speech engine (System.Speech,
started as a background PowerShell process with fixed text). No internet, no external API.

Settings (System Code/config/ui_settings.json, shared with alert_sound.py):
    alert_sound (emergency sound on/off; the existing header "Alert sound" checkbox), visual_flash,
    spoken_warning, speech_volume (0-100), notification_cooldown_s.
"""
import json
import os
import queue
import subprocess
import threading
import time
import tkinter as tk

try:
    import winsound
except ImportError:              # not Windows: sounds become no-ops
    winsound = None

try:
    from alert_urgency import RANK, urgency_level
except ImportError:              # pragma: no cover
    RANK, urgency_level = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}, (lambda a: "Low")

FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
SETTINGS_PATH = os.path.join(os.path.dirname(FRONTEND_DIR), "config", "ui_settings.json")
CHIME_PATH = os.path.join(FRONTEND_DIR, "sounds", "anomaly_alert.wav")

DEFAULTS = {"alert_sound": True, "visual_flash": True, "spoken_warning": True, "speech_volume": 80,
            "notification_cooldown_s": 15, "detection_alarm_gap_s": 5}

MESSAGES = {"High": "Warning! Warning! High anomaly detected!",
            "Critical": "Emergency! Critical anomaly detected! Immediate attention required!"}

# (frequency Hz, duration ms); frequency 0 = pause
PATTERNS = {"Critical": [(880, 220), (620, 220)] * 4,
            "High": [(1050, 160), (0, 90)] * 3,
            "Medium": [(760, 150), (960, 210)],
            "Low": "chime",
            # Live detection results alarm: repeating beeps for 3.2 s (at least 3 s, as requested)
            "Detection": [(1250, 140), (0, 60)] * 16}

# sound queue order: most urgent first
SOUND_PRIORITY = {"Critical": 0, "High": 1, "Detection": 2, "Medium": 3, "Low": 4}
DETECTION_ALARM_MS = sum(ms for _, ms in PATTERNS["Detection"])
DETECTION_BLINK = {"on": "#C62828", "period_ms": 250}

FLASH = {"Critical": {"color": "#FF2D2D", "thickness": 16, "blinks": 8, "period_ms": 280,
                      "banner": "CRITICAL ANOMALY DETECTED - immediate attention required (open the Alert Center)"},
         "High": {"color": "#FF9500", "thickness": 10, "blinks": 5, "period_ms": 320,
                  "banner": "HIGH-URGENCY ANOMALY DETECTED - review it in the Alert Center"},
         "Medium": {"color": "#FFD60A", "thickness": 6, "blinks": 2, "period_ms": 400, "banner": None},
         "Low": None}


# ---------------------------------------------------------------------------------- players
def play_pattern(level):
    """Blocking (runs on the sound worker thread)."""
    if winsound is None:
        raise RuntimeError("winsound is not available on this platform")
    pattern = PATTERNS.get(level)
    if pattern == "chime":
        if os.path.exists(CHIME_PATH):
            winsound.PlaySound(CHIME_PATH, winsound.SND_FILENAME | winsound.SND_NODEFAULT)
        return
    for freq, ms in pattern or []:
        if freq:
            winsound.Beep(int(freq), int(ms))
        else:
            time.sleep(ms / 1000.0)


class PowerShellSpeaker:
    """Windows built-in speech (System.Speech) in a background process; text is a fixed message."""

    def speak(self, text, volume):
        safe = str(text).replace("'", "")
        vol = max(0, min(100, int(volume)))
        script = ("Add-Type -AssemblyName System.Speech; "
                  "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                  f"$s.Volume = {vol}; $s.Rate = 0; $s.Speak('{safe}')")
        return subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


# ---------------------------------------------------------------------------------- manager
class EmergencyNotifier:
    def __init__(self, settings_path=SETTINGS_PATH, player=play_pattern, speaker=None, clock=time.monotonic):
        self.settings_path = settings_path
        self._player = player
        self._speaker = speaker if speaker is not None else PowerShellSpeaker()
        self._clock = clock
        self._lock = threading.Lock()
        self._seen = {}
        self._last_notify = None
        self._sounds = queue.PriorityQueue(maxsize=6)
        self._alarm_next_ok = None     # earliest time the next Live detection alarm may start
        self._panel_blink = None       # Live detection results blink state
        self._seq = 0
        self._sound_thread = None
        self._speech = None            # (process, level)
        self._flash = None
        self.log = []                  # (level, actions) for verification
        self.failures = 0
        self._warned = set()

    # -- settings -----------------------------------------------------------------------------
    def settings(self):
        try:
            with open(self.settings_path, encoding="utf-8") as fh:
                data = json.load(fh)
            data = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            data = {}
        return {k: data.get(k, v) for k, v in DEFAULTS.items()}

    def save_settings(self, **values):
        try:
            with open(self.settings_path, encoding="utf-8") as fh:
                data = json.load(fh)
            data = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            data = {}
        for k, v in values.items():
            if k in DEFAULTS:
                data[k] = v
        os.makedirs(os.path.dirname(self.settings_path), exist_ok=True)
        tmp = self.settings_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, self.settings_path)
        # keep alert_sound.py's in-memory switch (header checkbox) in step
        try:
            from alert_sound import notifier as chime
            chime.enabled = bool(data.get("alert_sound", True))
        except Exception:
            pass

    # -- alert intake ---------------------------------------------------------------------------
    @staticmethod
    def key_of(alert):
        return ("alert", alert.get("id"), alert.get("first_seen"), alert.get("src_ip"), alert.get("dst_ip"))

    def mark_seen(self, alert):
        """Alert that already existed when monitoring/polling started: never announced (None = silent)."""
        with self._lock:
            self._seen[self.key_of(alert)] = None

    def is_known(self, alert):
        return self.key_of(alert) in self._seen

    def review(self, alerts, root=None):
        """Check the current alert list: new alerts and escalations to Critical. Returns actions per alert."""
        out = []
        for a in reversed(list(alerts or [])):      # oldest first
            acts = self.handle_alert(a, root=root)
            if acts:
                out.append((a.get("id"), acts))
        return out

    def handle_alert(self, alert, root=None):
        """A newly confirmed alert. Returns the list of actions started (for logging and tests)."""
        level = urgency_level(alert)
        key = self.key_of(alert)
        s = self.settings()
        with self._lock:
            if key in self._seen:
                # an incident that grows into Critical is announced once more, as Critical;
                # every other update of a known alert stays silent
                if level != "Critical" or self._seen[key] in (None, "Critical"):
                    return []
            self._seen[key] = level
            if len(self._seen) > 5000:
                self._seen.pop(next(iter(self._seen)))
            now = self._clock()
            # The cooldown only holds back repeated flashes and spoken warnings. Every new alert still
            # gets its sound (alerts used to stay silent when they arrived within the cooldown).
            cooling = (level != "Critical" and self._last_notify is not None
                       and now - self._last_notify < float(s["notification_cooldown_s"]))
            if not cooling:
                self._last_notify = now
        actions = []
        if s["alert_sound"]:
            if self._queue_sound(level):
                actions.append("sound")
        if cooling:
            actions.append("cooldown: no flash or speech")
        else:
            if s["visual_flash"] and root is not None and FLASH.get(level):
                if self._start_flash(root, level):
                    actions.append("flash")
            if s["spoken_warning"] and level in MESSAGES:
                if self._say(level, s["speech_volume"]):
                    actions.append("speech")
        self.log.append((level, actions))
        return actions

    # -- Live detection results alarm ----------------------------------------------------------------
    def detection_alarm(self, widgets, root=None):
        """The Live detection results panel shows a newly detected anomaly: repeating alarm sound for
        DETECTION_ALARM_MS (at least 3 s) and the panel blinks red for the same time. While an alarm is
        running, or within detection_alarm_gap_s after it, further detections do not restart it (so a
        sustained attack gives a repeating, not a continuous, alarm). Returns the actions started."""
        s = self.settings()
        now = self._clock()
        with self._lock:
            if self._alarm_next_ok is not None and now < self._alarm_next_ok:
                return []
            self._alarm_next_ok = now + DETECTION_ALARM_MS / 1000.0 + float(s["detection_alarm_gap_s"])
        actions = []
        if s["alert_sound"] and self._queue_sound("Detection"):
            actions.append("sound")
        if s["visual_flash"] and widgets and self._start_blink(widgets):
            actions.append("blink")
        self.log.append(("Detection", actions))
        return actions

    def _start_blink(self, widgets):
        alive = [w for w in widgets if w is not None and w.winfo_exists()]
        if not alive:
            return False
        if self._panel_blink is not None:
            self._end_blink(self._panel_blink)
        state = {"widgets": [(w, w.cget("bg")) for w in alive], "left": DETECTION_ALARM_MS // DETECTION_BLINK[
            "period_ms"], "on": False,
                 # text turns white while the panel is red, so the red "ANOMALY DETECTED" stays readable
                 "texts": [(w, w.cget("fg")) for w in alive if "fg" in w.keys()]}
        self._panel_blink = state
        self._blink_step(state)
        return True

    def _blink_step(self, state):
        if self._panel_blink is not state:
            return
        try:
            if state["left"] <= 0:
                self._end_blink(state)
                return
            state["on"] = not state["on"]
            for w, normal in state["widgets"]:
                w.configure(bg=DETECTION_BLINK["on"] if state["on"] else normal)
            texts = []
            for w, normal_fg in state["texts"]:
                if state["on"]:
                    current = w.cget("fg")
                    normal_fg = current if current != "#FFFFFF" else normal_fg   # app may recolour it meanwhile
                    w.configure(fg="#FFFFFF")
                else:
                    w.configure(fg=normal_fg)
                texts.append((w, normal_fg))
            state["texts"] = texts
            state["left"] -= 1
            state["widgets"][0][0].after(DETECTION_BLINK["period_ms"], lambda: self._blink_step(state))
        except tk.TclError:
            self._end_blink(state)

    def _end_blink(self, state):
        for w, normal in state["widgets"]:
            try:
                w.configure(bg=normal)
            except tk.TclError:
                pass
        for w, normal_fg in state.get("texts", []):
            try:
                if w.cget("fg") == "#FFFFFF":
                    w.configure(fg=normal_fg)
            except tk.TclError:
                pass
        if self._panel_blink is state:
            self._panel_blink = None

    def blinking(self):
        return self._panel_blink is not None

    # -- sound ---------------------------------------------------------------------------------
    def _queue_sound(self, level):
        with self._lock:
            self._seq += 1
            try:
                self._sounds.put_nowait((SOUND_PRIORITY.get(level, 4), self._seq, level))
            except queue.Full:
                return False              # never pile up repeated sounds
            if self._sound_thread is None or not self._sound_thread.is_alive():
                self._sound_thread = threading.Thread(target=self._sound_worker, daemon=True,
                                                      name="cs-emergency-sound")
                self._sound_thread.start()
        return True

    def _sound_worker(self):
        while True:
            try:
                _, _, level = self._sounds.get(timeout=0.5)
            except queue.Empty:
                # decide to stop under the lock that _queue_sound uses, so a sound queued at this
                # moment is never left behind without a worker (alerts used to stay silent then)
                with self._lock:
                    if self._sounds.empty():
                        self._sound_thread = None
                        return
                continue
            try:
                self._player(level)
            except Exception as exc:
                self._report("sound", exc)

    # -- speech --------------------------------------------------------------------------------
    def _say(self, level, volume):
        with self._lock:
            current = self._speech
            if current is not None and current[0].poll() is None:
                if RANK[level] < RANK[current[1]]:          # Critical interrupts High
                    try:
                        current[0].terminate()
                    except Exception:
                        pass
                else:
                    return False                            # never overlap announcements
            try:
                proc = self._speaker.speak(MESSAGES[level], volume)
            except Exception as exc:
                self._report("speech", exc)
                self._speech = None
                return False
            self._speech = (proc, level)
        return True

    def speaking(self):
        cur = self._speech
        return cur is not None and cur[0].poll() is None

    def stop_speech(self):
        cur = self._speech
        if cur is not None and cur[0].poll() is None:
            try:
                cur[0].terminate()
            except Exception:
                pass

    # -- flash ---------------------------------------------------------------------------------
    def _start_flash(self, root, level):
        spec = FLASH[level]
        try:
            top = root.winfo_toplevel()
        except tk.TclError:
            return False
        old = self._flash
        if old is not None:
            if RANK[old["level"]] < RANK[level]:
                return False                                # a more urgent flash is still running
            self._end_flash(old)
        t = spec["thickness"]
        edges = [tk.Frame(top, bg=spec["color"]) for _ in range(4)]
        places = [dict(relx=0, rely=0, relwidth=1, height=t), dict(relx=0, rely=1, relwidth=1, height=t, anchor="sw"),
                  dict(relx=0, rely=0, relheight=1, width=t), dict(relx=1, rely=0, relheight=1, width=t, anchor="ne")]
        banner = None
        if spec["banner"]:
            banner = tk.Label(top, text=spec["banner"], bg=spec["color"], fg="#FFFFFF" if level == "Critical"
                              else "#1A1A1A", font=("Roboto Condensed", 13, "bold"), padx=16, pady=6)
        state = {"level": level, "edges": edges, "places": places, "banner": banner, "left": spec["blinks"] * 2,
                 "on": False, "top": top, "period": spec["period_ms"]}
        self._flash = state
        self._blink(state)
        return True

    def _blink(self, state):
        if self._flash is not state:
            return
        try:
            if state["left"] <= 0:
                self._end_flash(state)
                return
            state["on"] = not state["on"]
            for edge, p in zip(state["edges"], state["places"]):
                if state["on"]:
                    edge.place(**p)
                    edge.lift()
                else:
                    edge.place_forget()
            if state["banner"] is not None:          # banner stays for the whole (short) warning
                state["banner"].place(relx=0.5, y=24, anchor="n")
                state["banner"].lift()
            state["left"] -= 1
            state["top"].after(state["period"], lambda: self._blink(state))
        except tk.TclError:
            self._end_flash(state)

    def _end_flash(self, state):
        for w in state["edges"] + ([state["banner"]] if state["banner"] is not None else []):
            try:
                w.destroy()
            except tk.TclError:
                pass
        if self._flash is state:
            self._flash = None

    def flashing(self):
        return self._flash is not None

    # -- errors --------------------------------------------------------------------------------
    def _report(self, what, exc):
        self.failures += 1
        if what not in self._warned:
            self._warned.add(what)
            print(f"[!] Emergency {what} unavailable ({exc}); monitoring continues.")


notifier = EmergencyNotifier()


# ---------------------------------------------------------------------------------- settings dialog
def open_notification_settings(parent, colors=None, manager=None):
    """Emergency Sound / Visual Warning Flash / Spoken Warning on-off, speech volume, cooldown."""
    m = manager or notifier
    c = colors or {"BG": "#011425", "PANEL": "#164979", "TEXT": "#D6DCE2"}
    bg, panel, text = c["BG"], c["PANEL"], c["TEXT"]
    s = m.settings()
    win = tk.Toplevel(parent)
    win.title("Notification settings")
    win.configure(bg=bg)
    win.transient(parent.winfo_toplevel())
    win.resizable(False, False)
    tk.Label(win, text="Alert notifications", bg=bg, fg=text, font=("Roboto Condensed", 15, "bold")).pack(
        anchor="w", padx=18, pady=(14, 2))
    tk.Label(win, text="For newly confirmed alerts, by urgency. Critical and High alerts use an emergency sound, a "
                       "screen-edge flash and a spoken warning. Notifications never change detection.",
             bg=bg, fg="#AFC3D6", font=("Roboto Condensed", 10), wraplength=460, justify="left").pack(
        anchor="w", padx=18, pady=(0, 8))
    box = tk.Frame(win, bg=panel)
    box.pack(fill="x", padx=18)
    vars_ = {}
    for key, label in (("alert_sound", "Emergency sound"), ("visual_flash", "Visual warning flash"),
                       ("spoken_warning", "Spoken warning")):
        v = tk.BooleanVar(master=win, value=bool(s[key]))
        tk.Checkbutton(box, text=label, variable=v, bg=panel, fg=text, selectcolor="#0A192F", activebackground=panel,
                       activeforeground=text, font=("Roboto Condensed", 11), anchor="w").pack(fill="x", padx=10,
                                                                                            pady=1)
        vars_[key] = v
    row = tk.Frame(box, bg=panel)
    row.pack(fill="x", padx=10, pady=(6, 2))
    tk.Label(row, text="Speech volume", bg=panel, fg=text, font=("Roboto Condensed", 11)).pack(side="left")
    vol = tk.Scale(row, from_=0, to=100, orient="horizontal", length=200, bg=panel, fg=text, highlightthickness=0,
                   troughcolor="#0A192F")
    vol.set(int(s["speech_volume"]))
    vol.pack(side="left", padx=10)
    row2 = tk.Frame(box, bg=panel)
    row2.pack(fill="x", padx=10, pady=(2, 10))
    tk.Label(row2, text="Cooldown between notifications (s)", bg=panel, fg=text,
             font=("Roboto Condensed", 11)).pack(side="left")
    cool = tk.Spinbox(row2, from_=0, to=300, width=5, font=("Roboto Condensed", 11))
    cool.delete(0, "end")
    cool.insert(0, str(int(s["notification_cooldown_s"])))
    cool.pack(side="left", padx=10)
    msg = tk.Label(win, text="", bg=bg, fg="#7CFC9A", font=("Roboto Condensed", 10))
    msg.pack(anchor="w", padx=18)

    def values():
        try:
            cooldown = max(0, min(300, int(float(cool.get()))))
        except ValueError:
            cooldown = DEFAULTS["notification_cooldown_s"]
        out = {k: bool(v.get()) for k, v in vars_.items()}
        out.update(speech_volume=int(vol.get()), notification_cooldown_s=cooldown)
        return out

    def save():
        try:
            m.save_settings(**values())
        except OSError as exc:
            msg.config(text=f"Not saved: {exc}", fg="#FFB347")
            return
        win.destroy()

    def test(level):
        demo = {"id": f"test-{level}-{time.time()}", "first_seen": "test", "src_ip": "", "dst_ip": "",
                "anomaly_score": 1.0 if level == "Critical" else 0.72, "threshold": 0.5,
                "anomalous_flows": 150 if level == "Critical" else 25,
                "anomaly_type": "Possible DoS" if level == "Critical" else "Possible Port Scanning",
                "evidence_strength": "Strong" if level == "Critical" else "Moderate"}
        m._last_notify = None                     # a test is never held back by the cooldown
        actions = m.handle_alert(demo, root=parent)
        msg.config(text=f"Test {level}: {', '.join(actions) or 'all notification types are switched off'} "
                        f"(saved settings; test only, no alert recorded).", fg="#7CFC9A")

    bar = tk.Frame(win, bg=bg)
    bar.pack(fill="x", padx=18, pady=12)
    tk.Button(bar, text="Test High", command=lambda: test("High"), width=10).pack(side="left")
    tk.Button(bar, text="Test Critical", command=lambda: test("Critical"), width=11).pack(side="left", padx=6)
    tk.Button(bar, text="Cancel", command=win.destroy, width=9).pack(side="right")
    tk.Button(bar, text="Save", command=save, width=9).pack(side="right", padx=6)
    win.bind("<Escape>", lambda e: win.destroy())
    return win
