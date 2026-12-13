"""
alert_center.py - dashboard widgets for panel recommendations 2-4, shared by dashboard.py and
CyberSentry_single.py:

  build_alert_summary()  urgency summary row: Total / Critical / High / Medium / Low confirmed alerts,
                         counted from the real alert records; each chip opens the Alert Center filtered
                         to that level.
  build_device_panel()   "This device" panel: device name, selected interface, local IP, MAC address,
                         interface and monitoring status (backend/device_info.py).
  open_alert_center()    window listing every confirmed alert, most urgent first, filterable by urgency,
                         with the full explanation of the selected alert (what was observed, why it was
                         flagged, urgency reasons, suspected category with its heuristic note).

Presentation only: alerts are read from the live engine's alert list; nothing here changes a decision.
"""
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk

import alert_urgency as U
from alert_text import severity_text

try:
    import device_info
except ImportError:
    device_info = None


def _font(size, bold=False):
    return ("Roboto Condensed", size, "bold") if bold else ("Roboto Condensed", size)


# ------------------------------------------------------------------------------ urgency summary
def build_alert_summary(parent, colors, on_open):
    """Chips in a row; returns frame with .update(alerts). on_open(level or None) opens the Alert Center."""
    frame = tk.Frame(parent, bg=colors["PANEL"])
    chips = {}
    for i, key in enumerate(("Total",) + U.LEVELS):
        frame.grid_columnconfigure(i, weight=1, uniform="chips")
        color = colors["TEXT"] if key == "Total" else U.COLORS[key]
        box = tk.Frame(frame, bg="#0A192F", cursor="hand2", highlightthickness=2, highlightbackground=color)
        box.grid(row=0, column=i, sticky="nsew", padx=5, pady=8)
        value = tk.Label(box, text="0", bg="#0A192F", fg=color, font=_font(20, True), cursor="hand2")
        value.pack(pady=(6, 0))
        # plain level name: fits the box at narrow widths; the colour and box order carry the urgency
        caption = tk.Label(box, text="All alerts" if key == "Total" else key.upper(), bg="#0A192F", fg=color,
                           font=_font(9, True), cursor="hand2")
        caption.pack(pady=(0, 6))
        level = None if key == "Total" else key
        for w in (box, value, caption):
            w.bind("<Button-1>", lambda e, lv=level: on_open(lv))
        chips[key] = value
    note = tk.Label(frame, bg=colors["PANEL"], fg="#AFC3D6", font=_font(9), anchor="w",
                    text="Click a box to open the Alert Center at that level (newest 200 alerts kept).")
    note.grid(row=1, column=0, columnspan=len(chips), sticky="w", padx=8, pady=(0, 4))

    def update(alerts):
        counts = U.count_by_level(alerts)
        for key, label in chips.items():
            if label.winfo_exists():
                label.config(text=str(counts.get(key, 0)))
    frame.update_counts = update
    return frame


# ------------------------------------------------------------------------------ device panel
def build_device_panel(parent, colors):
    """Label/value grid; returns frame with .update(interface, monitoring_state)."""
    frame = tk.Frame(parent, bg=colors["PANEL"])
    frame.grid_columnconfigure(1, weight=1)
    values = {}
    labels = ("Device name", "Network interface", "Local IP address", "MAC address (this adapter)",
              "Interface status", "Monitoring status")
    # short display names so the values keep their room at narrow widths (reports use the full names)
    short = {"Device name": "Device", "Network interface": "Interface", "Local IP address": "Local IP",
             "MAC address (this adapter)": "MAC (this PC)", "Interface status": "Link",
             "Monitoring status": "Monitoring"}
    for r, name in enumerate(labels):
        tk.Label(frame, text=short[name], bg=colors["PANEL"], fg="#AFC3D6", font=_font(9), anchor="w").grid(
            row=r, column=0, sticky="w", padx=(10, 6), pady=0)
        v = tk.Label(frame, text="-", bg=colors["PANEL"], fg=colors["TEXT"], font=_font(9, True), anchor="w")
        v.grid(row=r, column=1, sticky="w", padx=(0, 8))
        values[name] = v

    full = {}

    def fit(name):
        """Shorten a value with '…' only when it does not fit the panel's current width."""
        lbl = values.get(name)
        if lbl is None or not lbl.winfo_exists():
            return
        text = full.get(name, "-")
        avail = frame.winfo_width() - lbl.winfo_x() - 8
        if avail > 40:
            f = tkfont.Font(font=lbl.cget("font"))
            if f.measure(text) > avail:
                while len(text) > 4 and f.measure(text + "…") > avail:
                    text = text[:-1]
                text = text.rstrip() + "…"
        lbl.config(text=text)

    def update(interface, monitoring_state, force=False):
        if device_info is None:
            rows = [("Device name", "Unavailable")]
        else:
            rows = device_info.device_summary(interface, monitoring_state, force=force)
        for name, value in rows:
            full[name] = str(value)
            fit(name)
    frame.bind("<Configure>", lambda e: [fit(n) for n in list(full)], add="+")
    frame.update_device = update
    return frame


# ------------------------------------------------------------------------------ alert center window
_open_windows = {}


def explain(alert):
    """Plain-text explanation of one alert for the detail pane and reports."""
    u = U.urgency_of(alert)
    a = alert
    lines = [f"URGENCY: {u['level'].upper()} (points {u['score']})"]
    lines += [f"  - {r}" for r in u["reasons"]]
    lines += ["",
              f"What was observed: {a.get('anomaly_name', '-')} between {a.get('src_ip', '?')} and "
              f"{a.get('dst_ip', '?')} ({a.get('proto', '?')}); {a.get('anomalous_flows', '?')} anomalous "
              f"connection(s); first seen {a.get('first_seen', '?')}, last update {a.get('timestamp', '?')}.",
              f"Source device MAC: {a.get('src_mac') or 'Unavailable'} (from captured frames or this PC's ARP "
              f"table; shown only for local-network sources whose MAC is unambiguous).",
              f"Why it was flagged: the MAD-GAN pipeline scored these connections above the trained threshold "
              f"(highest anomaly score {_fmt(a.get('anomaly_score'))} vs threshold {_fmt(a.get('threshold'))}; "
              f"severity {severity_text(a.get('anomaly_score'), a.get('threshold'))}; highest DR-Score "
              f"{_fmt(a.get('dr_score'), 2)}).",
              f"Suspected category: {a.get('anomaly_type', 'Unclassified Anomaly')} "
              f"(evidence: {str(a.get('evidence_strength', 'Insufficient')).lower()}). This is a heuristic "
              f"description of the observed behaviour, not a confirmed attack.",
              "", f"Evidence: {a.get('explanation', '-')}",
              "", f"Cause: {a.get('cause', '-')}",
              "", f"Suggested action: {a.get('suggested_action', '-')}",
              "", "Urgency ranks alerts for attention; it does not change any detection decision."]
    return "\n".join(lines)


def _fmt(v, digits=4):
    try:
        return f"{float(v):.{digits}f}"
    except (TypeError, ValueError):
        return "n/a"


def open_alert_center(parent, get_alerts, colors, level=None, title_suffix=""):
    """One Alert Center window per app; reopening brings it to the front and applies the new filter."""
    key = str(parent.winfo_toplevel())
    win = _open_windows.get(key)
    if win is not None and win.winfo_exists():
        win.set_filter(level)
        win.lift()
        win.focus_force()
        return win

    bg, panel, text = colors["BG"], colors["PANEL"], colors["TEXT"]
    win = tk.Toplevel(parent)
    win.title("CyberSentry - Alert Center" + title_suffix)
    win.configure(bg=bg)
    win.geometry("1180x700")
    win.minsize(900, 520)
    _open_windows[key] = win

    top = tk.Frame(win, bg=bg)
    top.pack(fill="x", padx=12, pady=(12, 6))
    tk.Label(top, text="Alert Center", bg=bg, fg=text, font=_font(18, True)).pack(side="left")
    tk.Label(top, text="   Confirmed alerts, most urgent first. Urgency is a triage aid; categories are "
                       "suspected, not confirmed attacks.", bg=bg, fg="#AFC3D6", font=_font(10)).pack(side="left")
    filt = tk.StringVar(value=level or "All")
    bar = tk.Frame(win, bg=bg)
    bar.pack(fill="x", padx=12)
    tk.Label(bar, text="Show:", bg=bg, fg=text, font=_font(11)).pack(side="left")
    for name in ("All",) + U.LEVELS:
        tk.Radiobutton(bar, text=name if name == "All" else U.BADGES[name], variable=filt, value=name,
                       indicatoron=False, bg=panel, fg=text if name == "All" else U.COLORS[name],
                       selectcolor="#2385C6", activebackground="#2385C6", font=_font(10, True), padx=12, pady=4,
                       bd=0, command=lambda: refresh()).pack(side="left", padx=3)
    count_lbl = tk.Label(bar, bg=bg, fg="#AFC3D6", font=_font(10))
    count_lbl.pack(side="right")

    body = tk.PanedWindow(win, orient="vertical", bg=bg, sashwidth=6, bd=0)
    body.pack(fill="both", expand=True, padx=12, pady=10)
    style = ttk.Style(win)
    style.configure("Alerts.Treeview", background="#0A192F", fieldbackground="#0A192F", foreground=text,
                    rowheight=26, font=_font(10))
    style.configure("Alerts.Treeview.Heading", background=panel, foreground=text, font=_font(10, True))
    style.map("Alerts.Treeview", background=[("selected", "#2385C6")], foreground=[("selected", "#061425")])
    table = tk.Frame(body, bg=panel)
    cols = ("urgency", "updated", "category", "pattern", "endpoints", "flows", "severity", "dr")
    heads = ("Urgency", "Last update", "Suspected category (evidence)", "Pattern", "Source -> Destination",
             "Connections", "Severity", "DR-Score")
    widths = (110, 140, 230, 200, 230, 90, 80, 70)
    tree = ttk.Treeview(table, columns=cols, show="headings", style="Alerts.Treeview", selectmode="browse")
    for c, h, w in zip(cols, heads, widths):
        tree.heading(c, text=h)
        tree.column(c, width=w, anchor="w", stretch=c in ("category", "pattern", "endpoints"))
    for lv in U.LEVELS:
        tree.tag_configure(lv, foreground=U.COLORS[lv])
    sb = ttk.Scrollbar(table, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    # sized to its rows (see refresh) so the Windows theme's white empty area is never shown
    tree.pack(side="left", fill="x", expand=True, anchor="n")
    sb.pack(side="right", fill="y")
    body.add(table, height=330)

    detail_box = tk.Frame(body, bg=panel)
    detail = tk.Text(detail_box, bg="#0A192F", fg=text, font=_font(10), wrap="word", bd=0, padx=10, pady=8,
                     height=12)
    detail.pack(side="left", fill="both", expand=True)
    dns_bar = tk.Frame(detail_box, bg=panel)
    dns_bar.pack(side="right", fill="y", padx=8, pady=8)
    dns_lbl = tk.Label(dns_bar, bg=panel, fg="#AFC3D6", font=_font(9), justify="left", wraplength=200,
                       text="DNS names are looked up only on request and are not a verified device identity.")
    dns_lbl.pack(anchor="n")
    body.add(detail_box, height=260)

    shown = {}

    def selected_alert():
        sel = tree.selection()
        return shown.get(sel[0]) if sel else None

    def show_detail(_e=None):
        a = selected_alert()
        detail.config(state="normal")
        detail.delete("1.0", "end")
        detail.insert("1.0", explain(a) if a else "Select an alert to see why it was flagged and how urgent it is.")
        detail.config(state="disabled")

    def resolve():
        a = selected_alert()
        if not a or device_info is None:
            return
        out = []

        def done(ip, name):
            out.append(f"{ip}: {name}")
            try:
                win.after(0, lambda: dns_lbl.config(text="DNS name (unverified)\n" + "\n".join(out)))
            except tk.TclError:
                pass
        for ip in (a.get("src_ip"), a.get("dst_ip")):
            cached = device_info.resolve_hostname(ip, callback=done)
            if cached:
                done(ip, cached)
        dns_lbl.config(text="Looking up DNS names...")
    tk.Button(dns_bar, text="Resolve host names", command=resolve, bg="#0A192F", fg=text, bd=0, padx=8,
              pady=4, font=_font(9, True), cursor="hand2").pack(anchor="n", pady=(10, 0))

    state = {"signature": None}

    def refresh():
        try:
            alerts = U.sort_by_urgency(get_alerts() or [])
        except Exception:
            alerts = []
        signature = (filt.get(), tuple((a.get("id"), a.get("first_seen"), a.get("timestamp"),
                                        a.get("anomalous_flows"), a.get("anomaly_type")) for a in alerts))
        if signature == state["signature"]:
            return                               # nothing changed: keep scroll position and selection
        state["signature"] = signature
        keep = selected_alert()
        tree.delete(*tree.get_children())
        shown.clear()
        level_filter = filt.get()
        visible = [a for a in alerts if level_filter == "All" or U.urgency_level(a) == level_filter]
        for a in visible:
            lv = U.urgency_level(a)
            iid = tree.insert("", "end", tags=(lv,), values=(
                U.BADGES[lv], a.get("timestamp", ""),
                f"{a.get('anomaly_type', 'Unclassified Anomaly')} ({str(a.get('evidence_strength', '')).lower()})",
                a.get("anomaly_name", ""), f"{a.get('src_ip', '?')} -> {a.get('dst_ip', '?')} ({a.get('proto', '')})",
                a.get("anomalous_flows", ""), severity_text(a.get("anomaly_score"), a.get("threshold")),
                _fmt(a.get("dr_score"), 2)))
            shown[iid] = a
            if keep is not None and a.get("id") == keep.get("id") and a.get("first_seen") == keep.get("first_seen"):
                tree.selection_set(iid)
        if not visible:
            tree.insert("", "end", values=("", "", "No confirmed alerts" + ("" if level_filter == "All" else
                                                                          f" at {level_filter} urgency"),
                                            "", "", "", "", ""))
        tree.configure(height=max(1, min(len(visible), 11)))
        count_lbl.config(text=f"{len(visible)} of {len(alerts)} alert(s) shown")
        show_detail()

    def tick():
        if win.winfo_exists():
            refresh()
            win.after(3000, tick)

    def set_filter(lv):
        filt.set(lv or "All")
        refresh()

    def select_alert(alert_id):
        for iid, a in shown.items():
            if a.get("id") == alert_id:
                tree.selection_set(iid)
                tree.see(iid)
                show_detail()
                return True
        return False

    tree.bind("<<TreeviewSelect>>", show_detail)
    win.set_filter = set_filter
    win.select_alert = select_alert
    win.protocol("WM_DELETE_WINDOW", lambda: (_open_windows.pop(key, None), win.destroy()))
    refresh()
    win.after(3000, tick)
    return win
