"""
gui.py - CyberSentry Live Simulation desktop application (Tkinter, standard library only).
"""
import datetime
import json
import os
import socket
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import APP_NAME, __version__, engine, lab_server, profiles, safety, scenarios
from .paths import ICON_PATH, LOG_DIR, SETTINGS_PATH

# The mixed-traffic demonstration appears in the profile list like a profile, but runs a scenario.
MIXED = profiles.Profile(
    "mixed_demo", "Mixed normal + suspicious traffic", "Mixed-Traffic Demonstration", "mixed", "mixed",
    "Normal background traffic (web, DNS, telemetry, downloads) runs the whole time; suspicious patterns are "
    "injected one at a time on a fixed timeline, with normal-only periods in between.",
    "Background = the Normal Traffic profiles; events = the dataset-based suspicious profiles.",
    ("http", "ftp", "dns", "sink", "tcp"),
    [profiles.Param("intensity", "Intensity", "Medium", 0, 0, "choice", ("Low", "Medium", "High", "Custom")),
     profiles.Param("duration_s", "Duration (s)", 240, 30, 600, "int"),
     profiles.Param("background_scale", "Custom: background x", 1.0, 0.25, 3.0, "float"),
     profiles.Param("event_scale", "Custom: suspicious x", 1.0, 0.25, 2.0, "float")])

BG = "#0B1B2B"
PANEL = "#12283D"
CARD = "#183450"
ACCENT = "#2E9BE6"
TEXT = "#E3EAF1"
MUTED = "#93A7BA"
GOOD = "#4CD787"
WARN = "#F2B84B"
BAD = "#FF6B6B"


def _fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0


def local_private_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if safety.classify(ip) == "private":
                ips.add(ip)
    except OSError:
        pass
    return sorted(ips)


def _dpi_aware():
    """Crisp text on scaled Windows displays (instead of a blurry bitmap-stretched window)."""
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


class SimulatorApp:
    def __init__(self):
        _dpi_aware()
        self.root = tk.Tk()
        self.root.title(f"{APP_NAME} {__version__}")
        self.root.configure(bg=BG)
        try:
            if os.path.exists(ICON_PATH):
                self.root.iconbitmap(default=ICON_PATH)
        except tk.TclError:
            pass
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w, h = int(min(sw * 0.94, 1900)), int(min(sh * 0.90, 1150))
        self.root.geometry(f"{w}x{h}+{max((sw - w) // 2, 0)}+{max((sh - h) // 2 - 20, 0)}")
        self.root.minsize(int(sw * 0.7), int(sh * 0.7))
        # Fill the work area: the fixed 90 %-of-screen height ran under the taskbar
        # and hid the Results export buttons.
        try:
            self.root.state("zoomed")
        except tk.TclError:
            pass

        self.engine = engine.SimulationEngine(on_log=self._queue_log)
        self.scenario = scenarios.ScenarioRunner(on_log=self._queue_log)
        self.active = self.engine          # whichever is running / ran last
        self.lab = lab_server.LabServer("127.0.0.1", log=self._queue_log)
        self._pending_logs = []
        self.profile = None
        self.param_vars = {}
        self.last_result = None
        self.settings = self._load_settings()

        self._style()
        self._build()
        self._select_first_profile()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(250, self._tick)

    # ------------------------------------------------------------- styling
    def _style(self):
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure(".", background=BG, foreground=TEXT, fieldbackground=CARD, font=("Segoe UI", 10))
        st.configure("Panel.TFrame", background=PANEL)
        st.configure("Card.TFrame", background=CARD)
        st.configure("TLabel", background=PANEL, foreground=TEXT)
        st.configure("Muted.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
        st.configure("Head.TLabel", background=PANEL, foreground=TEXT, font=("Segoe UI Semibold", 12))
        st.configure("Title.TLabel", background=BG, foreground=TEXT, font=("Segoe UI Semibold", 17))
        st.configure("Sub.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 10))
        st.configure("TileV.TLabel", background=CARD, foreground=TEXT, font=("Segoe UI Semibold", 12))
        st.configure("TileK.TLabel", background=CARD, foreground=MUTED, font=("Segoe UI", 9))
        st.configure("TCheckbutton", background=PANEL, foreground=TEXT)
        st.configure("TRadiobutton", background=PANEL, foreground=TEXT)
        # Dark indicator with a light mark when selected (the clam default drew an
        # unselected option as a filled white dot, so the selection looked inverted).
        for cls in ("TCheckbutton", "TRadiobutton"):
            st.configure(cls, indicatorbackground=CARD, indicatorforeground=TEXT)
            st.map(cls, background=[("active", PANEL)],
                   indicatorbackground=[("selected", ACCENT), ("!selected", CARD)])
        st.configure("TButton", background=CARD, foreground=TEXT, borderwidth=0, padding=(8, 5))
        st.map("TButton", background=[("active", ACCENT), ("disabled", "#22394F")],
               foreground=[("disabled", "#5E7286")])
        st.configure("Start.TButton", background="#1F8A4C", font=("Segoe UI Semibold", 11))
        st.map("Start.TButton", background=[("active", "#27A65C"), ("disabled", "#22394F")])
        st.configure("Stop.TButton", background="#B03A3A", font=("Segoe UI Semibold", 11))
        st.map("Stop.TButton", background=[("active", "#D04848"), ("disabled", "#22394F")])
        st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=24, borderwidth=0)
        st.configure("Treeview.Heading", background=PANEL, foreground=TEXT)
        st.map("Treeview", background=[("selected", ACCENT)])
        st.configure("TEntry", fieldbackground=CARD, foreground=TEXT, insertcolor=TEXT)
        st.configure("TSpinbox", fieldbackground=CARD, foreground=TEXT, arrowcolor=TEXT)
        st.configure("TCombobox", fieldbackground=CARD, foreground=TEXT, arrowcolor=TEXT)
        # Read-only comboboxes (Intensity) otherwise render light-grey text on a light field.
        st.map("TCombobox", fieldbackground=[("readonly", CARD)], foreground=[("readonly", TEXT)],
               selectbackground=[("readonly", CARD)], selectforeground=[("readonly", TEXT)])
        self.root.option_add("*TCombobox*Listbox.background", CARD)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)

    def _panel(self, parent, title):
        f = ttk.Frame(parent, style="Panel.TFrame", padding=10)
        ttk.Label(f, text=title, style="Head.TLabel").pack(anchor="w", pady=(0, 6))
        return f

    # ------------------------------------------------------------ layout
    def _build(self):
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=14, pady=(10, 4))
        ttk.Label(top, text="CyberSentry Live Simulation", style="Title.TLabel").pack(side="left")
        ttk.Label(top, text="   controlled traffic for testing CyberSentry's live monitoring  |  lab targets only",
                  style="Sub.TLabel").pack(side="left", pady=(6, 0))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=14, pady=6)
        body.grid_columnconfigure(0, weight=5, uniform="c")
        body.grid_columnconfigure(1, weight=6, uniform="c")
        body.grid_columnconfigure(2, weight=6, uniform="c")
        body.grid_rowconfigure(0, weight=1)

        left = tk.Frame(body, bg=BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        mid = tk.Frame(body, bg=BG)
        mid.grid(row=0, column=1, sticky="nsew", padx=(0, 8))
        right = tk.Frame(body, bg=BG)
        right.grid(row=0, column=2, sticky="nsew")

        self._build_network(left)
        self._build_categories(left)
        self._build_profile(mid)
        self._build_controls(mid)
        self._build_activity(right)
        self._build_results(right)

        logf = self._panel(mid, "Log")
        logf.pack(fill="both", expand=True, pady=(8, 0))
        self.log_text = tk.Text(logf, height=6, bg=CARD, fg=TEXT, insertbackground=TEXT, bd=0,
                                font=("Consolas", 9), wrap="word")
        self.log_text.pack(fill="both", expand=True)

    # A. network configuration
    def _build_network(self, parent):
        p = self._panel(parent, "A. Network configuration")
        p.pack(fill="x", pady=(0, 8))
        self.env = tk.StringVar(value=self.settings.get("env", "loopback"))
        ttk.Radiobutton(p, text="This PC (loopback 127.0.0.1)", value="loopback", variable=self.env,
                        command=self._env_changed).pack(anchor="w")
        ttk.Radiobutton(p, text="Private lab network (allowlisted host)", value="private", variable=self.env,
                        command=self._env_changed).pack(anchor="w")
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill="x", pady=(6, 2))
        ttk.Label(row, text="Target IP").pack(side="left")
        self.target = tk.StringVar(value=self.settings.get("target", "127.0.0.1"))
        ttk.Entry(row, textvariable=self.target, width=17).pack(side="left", padx=6)
        ttk.Button(row, text="Allowlist...", command=self._edit_allowlist).pack(side="left")
        self.authorized = tk.BooleanVar(value=False)
        ttk.Checkbutton(p, text="I am authorized to test this host", variable=self.authorized).pack(anchor="w", pady=2)

        lab = ttk.Frame(p, style="Panel.TFrame")
        lab.pack(fill="x", pady=(4, 0))
        self.lab_btn = ttk.Button(lab, text="Start lab target services", command=self._toggle_lab)
        self.lab_btn.pack(side="left")
        ttk.Button(lab, text="Check target", command=self._check_target).pack(side="left", padx=6)
        self.lab_status = ttk.Label(p, text="Lab services: stopped", style="Muted.TLabel", wraplength=300)
        self.lab_status.pack(anchor="w", pady=(4, 0))
        self.conn_status = ttk.Label(p, text="Target: not checked", style="Muted.TLabel", wraplength=300)
        self.conn_status.pack(anchor="w")
        self.remote_ports = None
        self._env_changed()

    # B. categories
    def _build_categories(self, parent):
        p = self._panel(parent, "B. Simulation profiles")
        p.pack(fill="both", expand=True)
        tv = ttk.Treeview(p, show="tree", selectmode="browse")
        demo = tv.insert("", "end", text=MIXED.category, open=True)
        tv.insert(demo, "end", iid=MIXED.id, text="  " + MIXED.name)
        for cat in profiles.CATEGORIES:
            items = [x for x in profiles.PROFILES if x.category == cat]
            if not items:
                continue
            node = tv.insert("", "end", text=cat, open=True)
            for prof in items:
                tag = "  " + ("[normal] " if prof.label == "normal" else "") + prof.name
                tv.insert(node, "end", iid=prof.id, text=tag)
        tv.pack(fill="both", expand=True)
        tv.bind("<<TreeviewSelect>>", self._on_select)
        self.tree = tv

    # C. profile configuration
    def _build_profile(self, parent):
        p = self._panel(parent, "C. Simulation configuration")
        p.pack(fill="x", pady=(0, 8))
        self.prof_title = ttk.Label(p, text="", style="Head.TLabel")
        self.prof_title.pack(anchor="w")
        self.prof_meta = ttk.Label(p, text="", style="Muted.TLabel", wraplength=430, justify="left")
        self.prof_meta.pack(anchor="w", pady=(2, 6))
        self.param_frame = ttk.Frame(p, style="Panel.TFrame")
        self.param_frame.pack(fill="x")
        self.limits_label = ttk.Label(p, text="", style="Muted.TLabel", wraplength=430, justify="left")
        self.limits_label.pack(anchor="w", pady=(8, 0))

    # D. controls
    def _build_controls(self, parent):
        p = self._panel(parent, "D. Execution controls")
        p.pack(fill="x")
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill="x")
        self.start_btn = ttk.Button(row, text="Start", style="Start.TButton", command=self.start)
        self.start_btn.pack(side="left", padx=(0, 6))
        self.stop_btn = ttk.Button(row, text="Stop", style="Stop.TButton", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Reset", command=self.reset).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Clear Logs", command=self.clear_logs).pack(side="left")

    # E. live activity
    def _build_activity(self, parent):
        p = self._panel(parent, "E. Live activity")
        p.pack(fill="x", pady=(0, 8))
        grid = ttk.Frame(p, style="Panel.TFrame")
        grid.pack(fill="x")
        self.tiles = {}
        keys = [("profile", "Selected profile"), ("status", "Status"), ("elapsed", "Elapsed"),
                ("attempts", "Conn. attempts"), ("ok", "Successful conn."), ("failed", "Failed conn."),
                ("requests", "Requests"), ("datagrams", "UDP sent / replies"), ("data", "Data sent / received"),
                ("sockets", "Open sockets")]
        for i, (k, label) in enumerate(keys):
            card = ttk.Frame(grid, style="Card.TFrame", padding=(8, 4))
            span = 3 if k == "profile" else 1
            if k == "profile":
                card.grid(row=0, column=0, columnspan=3, sticky="ew", padx=2, pady=2)
            else:
                idx = i - 1
                card.grid(row=1 + idx // 3, column=idx % 3, sticky="ew", padx=2, pady=2)
            ttk.Label(card, text=label, style="TileK.TLabel").pack(anchor="w")
            v = ttk.Label(card, text="-", style="TileV.TLabel")
            v.pack(anchor="w")
            self.tiles[k] = v
        for c in range(3):
            grid.grid_columnconfigure(c, weight=1, uniform="t")
        self.limit_now = ttk.Label(p, text="", style="Muted.TLabel", wraplength=430, justify="left")
        self.limit_now.pack(anchor="w", pady=(6, 0))

    # F. results
    def _build_results(self, parent):
        p = self._panel(parent, "F. Results")
        p.pack(fill="both", expand=True)
        self.summary = ttk.Label(p, text="No run yet.", style="TLabel", wraplength=430, justify="left")
        self.summary.pack(anchor="w")
        cols = ("profile", "status", "start", "end", "ok", "fail")
        tv = ttk.Treeview(p, columns=cols, show="headings", height=5)
        for c, h, w in zip(cols, ("Profile", "Status", "Start", "End", "OK", "Failed"), (150, 80, 70, 70, 45, 50)):
            tv.heading(c, text=h)
            tv.column(c, width=w, anchor="w" if c == "profile" else "center", stretch=c == "profile")
        tv.pack(fill="both", expand=True, pady=6)
        self.history = tv
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill="x")
        ttk.Button(row, text="Export selected run", command=self.export_selected).pack(side="left")
        ttk.Button(row, text="Export all runs", command=self.export_all).pack(side="left", padx=6)
        ttk.Button(row, text="Open logs folder", command=lambda: os.startfile(self._ensure_logdir())).pack(side="left")

    # --------------------------------------------------------- behaviour
    def _select_first_profile(self):
        pid = self.settings.get("profile", MIXED.id)
        known = dict(profiles.BY_ID, **{MIXED.id: MIXED})
        pid = pid if pid in known else MIXED.id
        self.tree.selection_set(pid)
        self.tree.see(pid)
        self._show_profile(known[pid])

    def _on_select(self, _e=None):
        if self.engine.running or self.scenario.running:
            return          # keep showing the settings of the run in progress
        sel = self.tree.selection()
        if sel and sel[0] == MIXED.id:
            self._show_profile(MIXED)
        elif sel and sel[0] in profiles.BY_ID:
            self._show_profile(profiles.BY_ID[sel[0]])

    def _show_profile(self, prof):
        self.profile = prof
        self.prof_title.configure(text=prof.name)
        is_mixed = prof.id == MIXED.id
        if is_mixed:
            rows = "\n".join(f"  {r['intensity']}: {r['duration_s']:.0f} s, background {r['background_rate_per_s']:g}/s, "
                             f"peak {r['peak_rate_per_s']:g}/s, up to {r['max_concurrency']} parallel, web every "
                             f"{r['web_request_every_s']:g} s, downloads {r['download_size_kb']} KB, "
                             f"{len(r['suspicious_events'])} suspicious events"
                             for r in scenarios.describe_limits())
            self.prof_meta.configure(text=f"{prof.purpose}\n\nIntensity limits:\n{rows}\n  Custom: Medium scaled by the "
                                          f"two factors below (refused if the peak exceeds "
                                          f"{safety.HARD_LIMITS['rate_per_s']:g}/s).\nGround truth (normal vs "
                                          f"suspicious, with the event timeline) is kept by the simulator only.")
        else:
            gt = "NORMAL" if prof.label == "normal" else "ATTACK-LIKE"
            ton = prof.ton_type if prof.ton_type != "-" else "none (volume test)"
            extra = "\nLoopback only (uses 127.0.0.x source addresses)." if prof.loopback_only else ""
            self.prof_meta.configure(text=f"{prof.purpose}\n\nDataset basis: {prof.dataset_basis}\n"
                                          f"Ground truth (kept by the simulator only): {gt}   |   TON_IoT type: {ton}{extra}")
        for w in self.param_frame.winfo_children():
            w.destroy()
        self.param_vars = {}
        for r, prm in enumerate(prof.params + ([] if is_mixed else profiles.COMMON)):
            ttk.Label(self.param_frame, text=prm.label).grid(row=r, column=0, sticky="w", pady=2)
            if prm.kind == "choice":
                var = tk.StringVar(value=prm.default)
                ttk.Combobox(self.param_frame, textvariable=var, values=prm.choices, state="readonly",
                             width=12).grid(row=r, column=1, sticky="w", padx=6)
                hint = ", ".join(prm.choices)
            else:
                hi = min(prm.high, safety.HARD_LIMITS[prm.limit_key]) if prm.limit_key else prm.high
                var = tk.StringVar(value=str(prm.default))
                ttk.Spinbox(self.param_frame, textvariable=var, from_=prm.low, to=hi,
                            increment=1 if prm.kind == "int" else 0.1, width=10).grid(row=r, column=1, sticky="w", padx=6)
                hint = f"{prm.low:g} - {hi:g}"
            ttk.Label(self.param_frame, text=hint, style="Muted.TLabel").grid(row=r, column=2, sticky="w")
            self.param_vars[prm.name] = var
        L = safety.HARD_LIMITS
        self.limits_label.configure(text=(f"Hard limits per run: {L['duration_s']} s, {L['connections']} connections, "
                                          f"{L['rate_per_s']:g} actions/s, {L['concurrency']} workers, "
                                          f"{L['transfer_mb']} MB per transfer, {L['total_transfer_mb']} MB total. "
                                          f"Values outside the ranges are clamped."))
        self.tiles["profile"].configure(text=prof.name)

    def _env_changed(self):
        if self.env.get() == "loopback":
            self.target.set("127.0.0.1")
        elif self.target.get().startswith("127."):
            allow = safety.load_allowlist()
            self.target.set(allow[0] if allow else "")

    def _edit_allowlist(self):
        current = ", ".join(safety.load_allowlist())
        text = simpledialog.askstring(
            "Allowlist", "Private lab hosts you own or are authorized to test (comma separated).\n"
                         "Only 10.x, 172.16-31.x and 192.168.x addresses are accepted.",
            initialvalue=current, parent=self.root)
        if text is None:
            return
        try:
            saved = safety.save_allowlist([a.strip() for a in text.split(",") if a.strip()])
            messagebox.showinfo("Allowlist", f"Saved: {', '.join(saved) or '(empty)'}", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Allowlist", str(exc), parent=self.root)

    def _toggle_lab(self):
        if self.lab.running:
            if self.engine.running or self.scenario.running:
                messagebox.showinfo("Busy", "Stop the running simulation first.", parent=self.root)
                return
            self.lab.stop()
            self.lab_btn.configure(text="Start lab target services")
            self.lab_status.configure(text="Lab services: stopped")
            return
        bind = "127.0.0.1"
        if self.env.get() == "private":
            mine = local_private_ips()
            ip = self.target.get().strip()
            if ip not in mine:
                messagebox.showinfo("Lab services",
                                    "Lab services run on the target machine. For a private lab target, run this app "
                                    "on that machine and start the services there; this PC's private addresses: "
                                    f"{', '.join(mine) or 'none'}.", parent=self.root)
                return
            try:
                bind = safety.validate_target(ip, authorized=self.authorized.get())
            except safety.TargetRejected as exc:
                messagebox.showerror("Lab services", str(exc), parent=self.root)
                return
        self.lab = lab_server.LabServer(bind, log=self._queue_log)
        try:
            ports = self.lab.start()
        except OSError as exc:
            messagebox.showerror("Lab services", str(exc), parent=self.root)
            return
        self.lab_btn.configure(text="Stop lab target services")
        self.lab_status.configure(text=f"Lab services on {bind}: " + ", ".join(f"{k} {v}" for k, v in ports.items()),
                                  foreground=GOOD)

    def _check_target(self):
        try:
            ip = safety.validate_target(self.target.get(), authorized=self.authorized.get())
        except (safety.TargetRejected, ValueError) as exc:
            self.conn_status.configure(text=f"Target rejected: {exc}", foreground=BAD)
            return
        ports = self._lab_ports()
        if not ports:
            self.conn_status.configure(text=f"{ip}: valid target; lab services not known (start them)", foreground=WARN)
            return
        reach = not lab_server.port_is_closed(ip, ports["http"])
        self.conn_status.configure(text=f"{ip}: valid target; lab web service on port {ports['http']} "
                                        f"{'reachable' if reach else 'NOT reachable'}",
                                   foreground=GOOD if reach else BAD)

    def _lab_ports(self):
        if self.lab.running and self.lab.bind_ip == self.target.get().strip():
            return dict(self.lab.ports)
        if self.env.get() == "private" and self.remote_ports is None:
            return {k: v[0] for k, v in lab_server.PORT_PLAN.items()}
        return self.remote_ports or {}

    def _params(self):
        out = {}
        for name, var in self.param_vars.items():
            out[name] = var.get()
        return out

    def start(self):
        if self.engine.running or self.scenario.running:
            return
        if self.profile is None:
            return
        try:
            target = safety.validate_target(self.target.get(), authorized=self.authorized.get())
        except (safety.TargetRejected, ValueError) as exc:
            messagebox.showerror("Target rejected", str(exc), parent=self.root)
            return
        if target.startswith("127.") and not self.lab.running and self.profile.needs:
            if messagebox.askyesno("Lab services", "Start the lab target services on 127.0.0.1 now?", parent=self.root):
                self._toggle_lab()
            else:
                return
        try:
            params = {k: (v if k in ("service", "intensity") else float(v)) for k, v in self._params().items()}
        except ValueError:
            messagebox.showerror("Invalid value", "Parameters must be numbers.", parent=self.root)
            return
        try:
            if self.profile.id == MIXED.id:
                custom = params["intensity"] == "Custom"
                self.current = self.scenario.start(
                    target, intensity=params["intensity"], duration_s=params["duration_s"],
                    lab_ports=self._lab_ports(), authorized=self.authorized.get(),
                    background_scale=params["background_scale"] if custom else 1.0,
                    event_scale=params["event_scale"] if custom else 1.0)
                self.active = self.scenario
            else:
                self.current = self.engine.start(self.profile, target, params, lab_ports=self._lab_ports(),
                                                 authorized=self.authorized.get())
                self.active = self.engine
        except Exception as exc:
            messagebox.showerror("Cannot start", str(exc), parent=self.root)
            return
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.tree.configure(selectmode="none")
        self._save_settings()

    def stop(self):
        self.active.stop()

    def reset(self):
        if self.engine.running or self.scenario.running:
            messagebox.showinfo("Busy", "Stop the running simulation first.", parent=self.root)
            return
        self._show_profile(self.profile)
        for k, v in self.tiles.items():
            if k != "profile":
                v.configure(text="-")
        self.summary.configure(text="No run selected.")
        self.limit_now.configure(text="")

    def clear_logs(self):
        self.log_text.delete("1.0", "end")

    def _queue_log(self, line):
        self._pending_logs.append(line)

    def _tick(self):
        if self._pending_logs:
            lines, self._pending_logs = self._pending_logs, []
            self.log_text.insert("end", "\n".join(lines) + "\n")
            self.log_text.see("end")
        r = self.active.current
        if r is not None:
            s = self.active.live_stats() if self.active is self.scenario else r.stats
            if r.started:
                start = datetime.datetime.fromisoformat(r.started)
                end = datetime.datetime.fromisoformat(r.ended) if r.ended else datetime.datetime.now()
                self.tiles["elapsed"].configure(text=f"{(end - start).total_seconds():.0f} s")
            color = {"running": GOOD, "completed": TEXT, "stopped": WARN, "limit-reached": WARN, "error": BAD}
            self.tiles["status"].configure(text=r.status.upper(), foreground=color.get(r.status, TEXT))
            self.tiles["profile"].configure(text=r.profile_name)
            self.tiles["attempts"].configure(text=str(s.connection_attempts))
            self.tiles["ok"].configure(text=str(s.successful_connections))
            self.tiles["failed"].configure(text=str(s.failed_connections))
            self.tiles["requests"].configure(text=str(s.requests + s.icmp_echoes))
            self.tiles["datagrams"].configure(text=f"{s.datagrams_sent} / {s.datagrams_received}")
            self.tiles["data"].configure(text=f"{_fmt_bytes(s.bytes_sent)}\n{_fmt_bytes(s.bytes_received)}")
            self.tiles["sockets"].configure(text=str(self.active.open_sockets()))
            self.limit_now.configure(text="Limits for this run: " + ", ".join(
                f"{k}={v}" for k, v in r.params.items() if k != "timeline"))
            if not self.active.running and str(self.start_btn["state"]) == "disabled":
                self._finished(r)
        self.root.after(250, self._tick)

    def _finished(self, r):
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.tree.configure(selectmode="browse")
        self.last_result = r
        s = r.stats
        self.summary.configure(text=(
            f"{r.profile_name}: {r.status.upper()}\nStart {r.started}   End {r.ended}\n"
            f"Target {r.target}; ground truth {r.ground_truth_label} (TON {r.ton_type})\n"
            f"{s.connection_attempts} connection attempts ({s.successful_connections} ok, {s.failed_connections} failed), "
            f"{s.requests} requests, {s.datagrams_sent} datagrams, {s.icmp_echoes} echoes, "
            f"{_fmt_bytes(s.bytes_sent)} sent, {_fmt_bytes(s.bytes_received)} received, {len(r.flows)} flows recorded"
            + (f"\nError: {r.error}" if r.error else "")))
        self.history.insert("", 0, iid=r.run_id, values=(r.profile_name, r.status, r.started[11:], r.ended[11:],
                                                         s.successful_connections, s.failed_connections))
        try:
            engine.export_run(r, self._ensure_logdir())   # every run is logged automatically
        except OSError as exc:
            self._queue_log(f"could not write run log: {exc}")

    def _ensure_logdir(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        return LOG_DIR

    def _all_history(self):
        return self.engine.history + self.scenario.history

    def export_selected(self):
        sel = self.history.selection()
        runs = [r for r in self._all_history() if r.run_id in sel] or ([self.last_result] if self.last_result else [])
        if not runs:
            messagebox.showinfo("Export", "No finished run to export.", parent=self.root)
            return
        folder = filedialog.askdirectory(parent=self.root, initialdir=self._ensure_logdir(), title="Export to folder")
        if folder:
            paths = [engine.export_run(r, folder)[0] for r in runs]
            messagebox.showinfo("Export", "Saved:\n" + "\n".join(paths), parent=self.root)

    def export_all(self):
        runs = self._all_history()
        if not runs:
            messagebox.showinfo("Export", "No finished runs yet.", parent=self.root)
            return
        folder = filedialog.askdirectory(parent=self.root, initialdir=self._ensure_logdir(), title="Export to folder")
        if folder:
            for r in runs:
                engine.export_run(r, folder)
            messagebox.showinfo("Export", f"Saved {len(runs)} runs to {folder}", parent=self.root)

    # ------------------------------------------------------------ settings
    def _load_settings(self):
        try:
            with open(SETTINGS_PATH, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_settings(self):
        try:
            os.makedirs(os.path.dirname(SETTINGS_PATH), exist_ok=True)
            with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
                json.dump({"env": self.env.get(), "target": self.target.get(),
                           "profile": self.profile.id if self.profile else ""}, f, indent=1)
        except OSError:
            pass

    def on_close(self):
        busy = self.engine.running or self.scenario.running
        if busy and not messagebox.askyesno("Quit", "A simulation is running. Stop it and quit?", parent=self.root):
            return
        self.scenario.stop()
        self.engine.stop()
        self.scenario.wait(5)
        self.engine.wait(3)
        self.lab.stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main():
    SimulatorApp().run()
