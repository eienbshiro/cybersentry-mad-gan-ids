import datetime
import os
import re
import subprocess
import sys
import threading
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, font, messagebox
from PIL import Image, ImageTk

# Project and Backend Directory Setup
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"

for path in (PROJECT_ROOT, BACKEND_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from responsive_layout import create_scrollable_page, make_responsive, set_scroll_limit
from live_sniffer_ids import LiveNetworkIDS, controller
from log_store import data_store
from test_writer import run_test_writer, simulated_feed_enabled
from evaluation_results import load_test_evaluation, confusion_cell_texts, metric_texts
import report_export
import replay_source
from alert_text import (SEVERITY_LEVELS, UNCLASSIFIED_STRENGTH, UNCLASSIFIED_TYPE, category_cell,
                        pipeline_status_text, severity_cell, severity_from_log, severity_text, suggested_action)
from live_ids_factory import create_live_ids
from account_store import authenticate
from environment_service import HeavyEnvironmentService
from environment_tab import build_environment_panel
from network_info import header_text
from ui_help import help_icon, place_help, titled_row
from help_texts import help_for
from chart_labels import chart_caption
from about_page import ABOUT_DESIGN_HEIGHT, bind_mousewheel, build_about_panel
from alert_sound import add_sound_toggle, notifier as alert_notifier
# Panel recommendations (2026-12-10): accounts, alert urgency, device information, report contents.
from account_page import build_account_panel
from alert_center import build_alert_summary, build_device_panel, explain as explain_alert, open_alert_center
from alert_urgency import BADGES as URGENCY_BADGES, COLORS as URGENCY_COLORS, sort_by_urgency, urgency_level
from report_options import ask_sections
from detail_sections import DetailsArea
from emergency_alerts import notifier as emergency_notifier, open_notification_settings
from login_options import add_login_links
import device_info

# three-level dashboard (2026-11-24) + urgency summary / this-device row (2026-12-10)
DASHBOARD_DESIGN_HEIGHT = 1470
ACCOUNTS_DESIGN_HEIGHT = 1024    # Accounts page fits one screen


# =============================================================
# CHART HELPERS (plain Tk canvases; all values come from data_store)
# =============================================================

CHART_NORMAL = "#55FF55"
CHART_ANOMALY = "#FF5555"
CHART_SIMULATED = "#9E9E9E"
CHART_REPLAY_NORMAL = "#2E8B57"
CHART_REPLAY_ANOMALY = "#B36B00"
CHART_TEXT = "#D6DCE2"
CHART_GRID = "#2C4A66"

# Display bands for the DR-Score of anomaly decisions. These are a
# presentation binning of the score, not a separate model output.
SEVERITY_BANDS = SEVERITY_LEVELS   # severity of flagged events, from the anomaly score (backend/alert_text.py)


def _canvas_size(canvas):
    canvas.update_idletasks()
    return max(canvas.winfo_width(), 50), max(canvas.winfo_height(), 50)


def draw_bar_chart(canvas, labels, values, colors, empty_text="No data yet"):
    canvas.delete("all")
    w, h = _canvas_size(canvas)
    if not values or max(values) <= 0:
        canvas.create_text(w / 2, h / 2, text=empty_text, fill=CHART_TEXT, font=("Roboto Condensed", 11))
        return
    top, bottom = 22, 24
    slot = w / len(values)
    peak = max(values)
    for i, (label, value, color) in enumerate(zip(labels, values, colors)):
        bar_h = (h - top - bottom) * value / peak
        x0, x1 = i * slot + slot * 0.2, (i + 1) * slot - slot * 0.2
        canvas.create_rectangle(x0, h - bottom - bar_h, x1, h - bottom, fill=color, outline="")
        canvas.create_text((x0 + x1) / 2, h - bottom - bar_h - 9, text=str(value), fill=CHART_TEXT, font=("Roboto Condensed", 10))
        canvas.create_text((x0 + x1) / 2, h - 10, text=label, fill=CHART_TEXT, font=("Roboto Condensed", 10))


def draw_line_chart(canvas, values, color="#DFFF00", y_max=None, empty_text="No data yet", markers=None):
    """values: list of floats (oldest first). markers: optional list of colors per point."""
    canvas.delete("all")
    w, h = _canvas_size(canvas)
    if not values:
        canvas.create_text(w / 2, h / 2, text=empty_text, fill=CHART_TEXT, font=("Roboto Condensed", 11))
        return
    left, right, top, bottom = 38, 10, 10, 18
    y_max = y_max or max(max(values), 1e-9)
    for frac in (0.0, 0.5, 1.0):
        y = top + (h - top - bottom) * (1 - frac)
        canvas.create_line(left, y, w - right, y, fill=CHART_GRID)
        canvas.create_text(left - 4, y, text=f"{y_max * frac:.2f}", anchor="e", fill=CHART_TEXT, font=("Roboto Condensed", 8))
    n = len(values)
    pts = []
    for i, v in enumerate(values):
        x = left + (w - left - right) * (i / max(n - 1, 1))
        y = top + (h - top - bottom) * (1 - min(v, y_max) / y_max)
        pts.append((x, y))
    if n > 1:
        canvas.create_line(*[c for p in pts for c in p], fill=color, width=2)
    for i, (x, y) in enumerate(pts):
        dot = markers[i] if markers else color
        canvas.create_oval(x - 3, y - 3, x + 3, y + 3, fill=dot, outline="")
    canvas.create_text(w - right, h - 6, text=f"last {n} decisions", anchor="e", fill=CHART_TEXT, font=("Roboto Condensed", 8))


def session_decisions(store, limit=60):
    """Oldest-first (timestamp, label, score, is_anomaly, is_simulated) from store.logs."""
    rows = []
    for rec in list(store.logs)[:limit]:
        label = str(rec[1]).upper()
        try:
            score = float(rec[2])
        except (TypeError, ValueError):
            score = 0.0
        rows.append((str(rec[0]), label, score, "ANOMALY" in label and not label.startswith("SIMULATED"),
                     label.startswith("SIMULATED")))
    return rows[::-1]


def decision_count_bars(stats):
    """(labels, values, colors) for the session-count bar charts. Replay bars
    appear only once a TON_IoT replay has produced decisions."""
    labels = ["Normal", "Anomaly", "Simulated"]
    values = [stats.get("normal", 0), stats.get("anomaly", 0), stats.get("simulated", 0)]
    colors = [CHART_NORMAL, CHART_ANOMALY, CHART_SIMULATED]
    if stats.get("replay_normal", 0) or stats.get("replay_anomaly", 0):
        labels += ["Replay N", "Replay A"]
        values += [stats.get("replay_normal", 0), stats.get("replay_anomaly", 0)]
        colors += [CHART_REPLAY_NORMAL, CHART_REPLAY_ANOMALY]
    return labels, values, colors


_PROTO_RE = re.compile(r"\(Proto: (\d+)\)")


def protocol_counts(store):
    """Live decisions kept in store.logs (newest 100) by protocol; replay/simulated rows excluded."""
    counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
    for rec in list(store.logs):
        label = str(rec[1]).upper()
        if label.startswith(("REPLAY", "SIMULATED")) or len(rec) < 4:
            continue
        m = _PROTO_RE.search(str(rec[3]))
        if m:
            counts[{"6": "TCP", "17": "UDP", "1": "ICMP"}.get(m.group(1), "Other")] += 1
    return counts


def severity_counts(store):
    """Flagged decisions per severity level (from each decision's anomaly score vs the threshold)."""
    counts = {name: 0 for name, _, _ in SEVERITY_BANDS}
    for rec in list(store.logs):
        level = severity_from_log(rec)
        if level:
            counts[level] += 1
    return counts


def decisions_per_minute(store, minutes=10):
    """{minute 'HH:MM': (normal, anomaly)} for the most recent minutes seen."""
    buckets = {}
    for ts, _, _, is_anomaly, is_sim in session_decisions(store, limit=len(store.logs)):
        if is_sim:
            continue
        minute = ts[11:16] if len(ts) >= 16 else ts[:5]
        n, a = buckets.get(minute, (0, 0))
        buckets[minute] = (n + (not is_anomaly), a + is_anomaly)
    keys = sorted(buckets)[-minutes:]
    return {k: buckets[k] for k in keys}


# =============================================================
# SHARED WINDOW / SIDEBAR / INTERFACE HELPERS
# =============================================================

SIDEBAR_PAGES = ("Dashboard", "Reports", "Visualization", "Detection Environment", "Accounts", "About")
SIDEBAR_BG = "#164979"
SIDEBAR_ACTIVE_BG = "#2385C6"
SIDEBAR_HOVER_BG = "#1D5B92"
SIDEBAR_TEXT = "#D6DCE2"
SIDEBAR_ACTIVE_TEXT = "#061425"


def center_window(window, width, height):
    """Size the window (never larger than the screen) and center it."""
    window.update_idletasks()
    screen_w = window.winfo_screenwidth()
    screen_h = window.winfo_screenheight()

    # Leave room for the title bar and the Windows taskbar.
    width = min(width, screen_w - 80)
    height = min(height, screen_h - 120)

    x = max((screen_w - width) // 2, 0)
    y = max((screen_h - height) // 2 - 20, 0)
    window.geometry(f"{width}x{height}+{x}+{y}")


def fit_sidebar_label(event):
    """Keep the original one-line label when it fits; on narrow windows use less inner padding
    and wrap between words (never mid-word), so labels like "Detection Environment" stay readable."""
    w = event.widget
    text_w = int(w.tk.call("font", "measure", w.cget("font"), w.cget("text")))
    if text_w + 60 <= event.width:
        w.configure(padx=30, wraplength=0)
    else:
        w.configure(padx=12, wraplength=max(event.width - 28, 40))


def build_sidebar(page, app, active_page, text_font):
    """Identical sidebar for every page, so switching tabs never shifts it."""
    sidebar = tk.Frame(page, bg=SIDEBAR_BG)
    sidebar.place(x=20, y=110, width=265, height=875)

    buttons = {}
    for index, name in enumerate(SIDEBAR_PAGES):
        is_active = name == active_page
        button = tk.Label(
            sidebar,
            text=name,
            font=text_font,
            bg=SIDEBAR_ACTIVE_BG if is_active else SIDEBAR_BG,
            fg=SIDEBAR_ACTIVE_TEXT if is_active else SIDEBAR_TEXT,
            anchor="w",
            padx=30,
            cursor="arrow" if is_active else "hand2",
        )
        button.place(x=22, y=22 + index * 90, width=225, height=75)
        # Wrap only when the scaled button is too narrow for the text (e.g. "Detection
        # Environment" at about 1100 px window width); full size stays one line.
        button.configure(justify="left")
        button.bind("<Configure>", fit_sidebar_label, add="+")

        if not is_active:
            button.bind("<Button-1>", lambda event, target=name: app.show_page(target.lower()))
            button.bind("<Enter>", lambda event: event.widget.configure(bg=SIDEBAR_HOVER_BG))
            button.bind("<Leave>", lambda event: event.widget.configure(bg=SIDEBAR_BG))

        buttons[name] = button

    # Signed-in account (panel recommendation 1); kept current by app.refresh_user_labels().
    user_label = tk.Label(sidebar, text="", bg=SIDEBAR_BG, fg="#AFC3D6", font=("Roboto Condensed", 10),
                          justify="left", anchor="w")
    user_label.place(x=24, y=22 + len(SIDEBAR_PAGES) * 90 + 10, width=220, height=60)
    app.__dict__.setdefault("user_labels", []).append(user_label)
    set_user_label(user_label, getattr(app, "current_user", None))

    # Emergency notification settings (sound / flash / spoken warning / volume / cooldown)
    link = tk.Label(sidebar, text="⚙ Notification settings", bg=SIDEBAR_BG, fg="#7FC4F0", cursor="hand2",
                    font=("Roboto Condensed", 10, "underline"), anchor="w")
    link.place(x=24, y=22 + len(SIDEBAR_PAGES) * 90 + 75, width=220, height=24)
    link.bind("<Button-1>", lambda e: open_notification_settings(page))

    return sidebar, buttons


def set_user_label(label, user):
    try:
        label.config(text=f"Signed in:\n{user.get('username', '')}\n{user.get('role', '')}" if user else "")
    except tk.TclError:
        pass


def list_capture_interfaces():
    """Real capture interface names from Npcap/scapy, best one first."""
    try:
        from scapy.all import conf, get_working_if

        skip_words = ("virtual", "wan miniport", "bluetooth")
        names = []
        for iface in conf.ifaces.values():
            description = str(getattr(iface, "description", "")).lower()
            if not getattr(iface, "ip", None) or any(word in description for word in skip_words):
                continue
            names.append(iface.name)

        working = get_working_if()
        working_name = getattr(working, "name", None)
        if working_name:
            if working_name in names:
                names.remove(working_name)
            names.insert(0, working_name)

        if names:
            return names
    except Exception as exc:
        print(f"[!] Could not list capture interfaces: {exc}")

    return ["Wi-Fi"]


# =============================================================
# LOGIN SCREEN
# =============================================================

class CyberSentryLogin:
    def __init__(self, parent, app):
        self.app = app
        self.root = tk.Frame(parent, bg="#f1f1f3")
        self.root.place(x=0, y=0, relwidth=1, relheight=1)

        BASE_DIR = Path(__file__).resolve().parent
        LOGO_PATH = BASE_DIR / "Cybersentry.png"

        self.logo_image = None
        self.original_logo = None

        if LOGO_PATH.exists():
            self.original_logo = Image.open(LOGO_PATH).convert("RGBA")
        else:
            print(f"\n[!] Warning: Cybersentry.png not found at {LOGO_PATH}\n")

        self.main = tk.Frame(self.root, bg="#f1f1f3")
        self.main.pack(fill="both", expand=True)

        self.create_left_panel()
        self.create_right_panel()

        self.root.bind("<Return>", lambda event: self.login())

    def create_left_panel(self):
        self.left_canvas = tk.Canvas(self.main, highlightthickness=0, bd=0)
        self.left_canvas.place(x=0, y=0, relwidth=0.56, relheight=1)
        self.left_canvas.bind("<Configure>", self.redraw_left_panel)

    def redraw_left_panel(self, event):
        canvas = self.left_canvas
        width, height = event.width, event.height
        canvas.delete("all")

        dark = (36, 36, 36)
        blue = (27, 73, 110)
        glow_width = int(width * 0.30)

        for x in range(width):
            if x < glow_width:
                ratio = x / glow_width
                fade = (1 - ratio) ** 2.8
                r = int(dark[0] + (blue[0] - dark[0]) * fade)
                g = int(dark[1] + (blue[1] - dark[1]) * fade)
                b = int(dark[2] + (blue[2] - dark[2]) * fade)
            else:
                r, g, b = dark

            canvas.create_line(x, 0, x, height, fill=f"#{r:02x}{g:02x}{b:02x}")

        self.draw_png_logo(canvas, width, height)

    def draw_png_logo(self, canvas, canvas_width, canvas_height):
        if self.original_logo is None:
            return

        logo_width = int(canvas_width * 0.88)
        orig_w, orig_h = self.original_logo.size
        logo_height = int(logo_width * (orig_h / orig_w))

        resized = self.original_logo.resize((logo_width, logo_height), Image.Resampling.LANCZOS)
        self.logo_image = ImageTk.PhotoImage(resized)
        canvas.create_image(canvas_width // 2, canvas_height // 2, image=self.logo_image, anchor="center")

    def create_right_panel(self):
        self.right_panel = tk.Frame(self.main, bg="#f1f1f3")
        self.right_panel.place(relx=0.56, y=0, relwidth=0.44, relheight=1)

        self.login_frame = tk.Frame(self.right_panel, bg="#f1f1f3")
        self.login_frame.place(relx=0.5, rely=0.52, anchor="center")

        tk.Label(self.login_frame, text="Welcome!", font=("Oswald", 44, "bold"), fg="#294a6a", bg="#f1f1f3").pack(anchor="w", pady=(0, 40))
        tk.Label(self.login_frame, text="Username", font=("Oswald", 20), fg="#363b47", bg="#f1f1f3").pack(anchor="w", pady=(0, 8))

        self.username_entry = self.create_rounded_entry(self.login_frame)
        self.username_entry["frame"].pack(pady=(0, 30))

        tk.Label(self.login_frame, text="Password", font=("Oswald", 20), fg="#363b47", bg="#f1f1f3").pack(anchor="w", pady=(0, 8))

        self.password_entry = self.create_rounded_entry(self.login_frame, show="*")
        self.password_entry["frame"].pack(pady=(0, 36))

        self.create_submit_button()

        # Forgot Password? / Create New Account (login_options.py; rules in account_store.py)
        self.login_message = tk.Label(self.login_frame, text="", font=("Roboto Condensed", 11), fg="#1B7F3B",
                                      bg="#f1f1f3", wraplength=330, justify="center")
        add_login_links(self.login_frame, on_message=lambda t: self.login_message.config(text=t)).pack(pady=(18, 4))
        self.login_message.pack()

    def create_rounded_entry(self, parent, show=None):
        width, height, radius = 330, 52, 20
        bg, border = "#f1f1f3", "#4a5260"

        frame = tk.Frame(parent, bg=bg, width=width, height=height)
        frame.pack_propagate(False)

        canvas = tk.Canvas(frame, width=width, height=height, bg=bg, highlightthickness=0, bd=0)
        canvas.place(x=0, y=0)

        self.rounded_rectangle(canvas, 2, 2, width - 2, height - 2, radius, fill=bg, outline=border, outline_width=2)

        entry = tk.Entry(frame, font=("Arial", 16), bg=bg, fg="#222222", relief="flat", bd=0, highlightthickness=0, insertbackground="#222222")
        if show:
            entry.configure(show=show)
        entry.place(x=22, y=10, width=width - 44, height=height - 20)

        return {"frame": frame, "entry": entry}

    def rounded_rectangle(self, canvas, x1, y1, x2, y2, radius, fill, outline, outline_width=1):
        canvas.create_rectangle(x1 + radius, y1, x2 - radius, y2, fill=fill, outline="")
        canvas.create_rectangle(x1, y1 + radius, x2, y2 - radius, fill=fill, outline="")
        canvas.create_oval(x1, y1, x1 + radius * 2, y1 + radius * 2, fill=fill, outline="")
        canvas.create_oval(x2 - radius * 2, y1, x2, y1 + radius * 2, fill=fill, outline="")
        canvas.create_oval(x1, y2 - radius * 2, x1 + radius * 2, y2, fill=fill, outline="")
        canvas.create_oval(x2 - radius * 2, y2 - radius * 2, x2, y2, fill=fill, outline="")

        canvas.create_line(x1 + radius, y1, x2 - radius, y1, fill=outline, width=outline_width)
        canvas.create_line(x1 + radius, y2, x2 - radius, y2, fill=outline, width=outline_width)
        canvas.create_line(x1, y1 + radius, x1, y2 - radius, fill=outline, width=outline_width)
        canvas.create_line(x2, y1 + radius, x2, y2 - radius, fill=outline, width=outline_width)

        canvas.create_arc(x1, y1, x1 + radius * 2, y1 + radius * 2, start=90, extent=90, style="arc", outline=outline, width=outline_width)
        canvas.create_arc(x2 - radius * 2, y1, x2, y1 + radius * 2, start=0, extent=90, style="arc", outline=outline, width=outline_width)
        canvas.create_arc(x1, y2 - radius * 2, x1 + radius * 2, y2, start=180, extent=90, style="arc", outline=outline, width=outline_width)
        canvas.create_arc(x2 - radius * 2, y2 - radius * 2, x2, y2, start=270, extent=90, style="arc", outline=outline, width=outline_width)

    def create_submit_button(self):
        width, height, radius = 140, 64, 22
        bg, button_color = "#f1f1f3", "#0d2334"

        self.button_canvas = tk.Canvas(self.login_frame, width=width, height=height, bg=bg, highlightthickness=0, bd=0, cursor="hand2")
        self.button_canvas.pack()

        self.rounded_rectangle(self.button_canvas, 2, 2, width - 2, height - 2, radius, fill=button_color, outline=button_color, outline_width=1)
        self.button_canvas.create_text(width // 2, height // 2, text="SUBMIT", fill="#eeeeee", font=("Oswald", 17, "bold"))
        self.button_canvas.bind("<Button-1>", lambda event: self.login())

    def login(self):
        username = self.username_entry["entry"].get().strip()
        password = self.password_entry["entry"].get().strip()

        # Local accounts (backend/account_store.py; salted hashes, the old auth.json account is migrated).
        ok, message, account = authenticate(username, password)
        if ok:
            print("[+] Login Successful!")
            self.app.current_user = account
            self.app.refresh_user_labels()
            try:
                self.app.show_page("dashboard")
            except Exception as exc:
                # e.g. a missing or damaged model file: say so instead of failing silently.
                self.app.set_window_mode("login")
                messagebox.showerror(
                    "CyberSentry could not start monitoring",
                    f"The detection model could not be loaded:\n\n{exc}\n\n"
                    "Check that the files in 'System Code\\model' are present and unmodified "
                    "(restore them from the backup if needed), then start CyberSentry again.",
                    parent=self.root)
        else:
            print("[-] Invalid Credentials. Please try again.")
            messagebox.showerror("Login failed", message, parent=self.root)


# =============================================================
# DASHBOARD PAGE WITH INTEGRATED IDS MONITORING
# =============================================================

class CyberSentryDashboard:
    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    CELL_BG = "#061827"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"
    GRID_LINE = "#B8C4CF"

    def __init__(self, parent, app):
        self.app = app
        self.root = create_scrollable_page(parent, self.BG, design_height=DASHBOARD_DESIGN_HEIGHT)
        self.data_store = data_store
        # v2 (redesigned) or v1 (original) pipeline, and the model, from System Code/config/live_settings.json
        self.ids = create_live_ids(interface=self.app.selected_interface, controller=controller,
                                   v1_class=LiveNetworkIDS)

        self.header_font = font.Font(family="Arial Narrow", size=-32, weight="bold")
        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.panel_font = font.Font(family="Roboto Condensed", size=-16)
        self.table_font = font.Font(family="Roboto Condensed", size=-14)

        self.build_ui()
        self.start_realtime_updates()

    def build_ui(self):
        self.create_header()
        self.create_sidebar()

        self.content_frame = tk.Frame(self.root, bg=self.BG)
        self.content_frame.place(x=312, y=110, width=1075, height=1330)

        self.show_dashboard()
        make_responsive(self.root, design_height=DASHBOARD_DESIGN_HEIGHT)

    def create_header(self):
        self.header = tk.Frame(self.root, bg=self.HEADER_BG)
        self.header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
        if logo_path.exists():
            logo_image = Image.open(logo_path)
            scale = min(600 / logo_image.width, 200 / logo_image.height)
            new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
            logo_image = logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image)

            tk.Label(self.header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0).place(x=10, y=(86 - new_h) // 2)

        self.network_status = tk.StringVar(value=header_text(self.app.selected_interface, self.app.control_state))
        tk.Label(self.header, textvariable=self.network_status, bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

    def create_sidebar(self):
        self.sidebar, self.sidebar_buttons = build_sidebar(self.root, self.app, "Dashboard", self.text_font)

    def on_show(self):
        """Called by the app each time this page is brought to the front."""
        self.network_status.set(header_text(self.app.selected_interface, self.app.control_state))

    def clear_content(self):
        for widget in self.content_frame.winfo_children():
            widget.destroy()

    def show_dashboard(self):
        self.clear_content()

        dashboard = tk.Frame(self.content_frame, bg=self.BG)
        dashboard.place(x=0, y=0, width=1075, height=1330)

        for col in range(3):
            dashboard.grid_columnconfigure(col, weight=1, uniform="dashboard")

        # Monitoring status, interface selector and On/Pause/Off live in the header
        # (assessor feedback 2026-11-24); same widgets and callbacks as before.
        self.create_header_controls()

        # ---- LEVEL 0 (panel 2026-12-10): how urgent are the alerts, and which device/interface is this?
        colors = {"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT}
        p_urgency = self.create_dashboard_panel(dashboard, "Alert urgency summary", 0, 0, height=140, columnspan=2)
        self.urgency_summary = build_alert_summary(p_urgency, colors, self.open_alert_center)
        self.urgency_summary.pack(fill="both", expand=True, padx=4)
        p_device = self.create_dashboard_panel(dashboard, "This device", 0, 2, height=140)
        self.device_panel = build_device_panel(p_device, colors)
        self.device_panel.pack(fill="both", expand=True, pady=3)

        # ---- LEVEL 1: is anomalous activity being detected? ("Real-time anomaly alert" and "Active anomaly
        # alert" were removed on the owner's request, 2026-12-10; the alert counts are in the urgency summary)
        p_result = self.create_dashboard_panel(dashboard, "Live detection results", 2, 0, height=70)
        self.result_panel = p_result
        self.result_label = tk.Label(p_result, text="NO DATA", font=self.panel_font, fg=self.TEXT, bg=self.DARK_BLUE)
        self.result_label.pack(expand=True, fill="both")

        p_score = self.create_dashboard_panel(dashboard, "DR-Score (diagnostic, not the decision)", 2, 1, height=70)
        self.dr_score_label = tk.Label(p_score, text="--", font=self.header_font, fg=self.TEXT, bg=self.DARK_BLUE)
        self.dr_score_label.pack(expand=True)

        p_time = self.create_dashboard_panel(dashboard, "Timestamp", 2, 2, height=70)
        self.time_label = tk.Label(p_time, text="--:--:--", font=self.panel_font, fg=self.TEXT, bg=self.DARK_BLUE)
        self.time_label.pack(expand=True)

        self.create_anomaly_table(dashboard, 3, 0, columnspan=3)

        # ---- Summary first (2026-12-10): secondary information behind "View More Details",
        # grouped; every existing panel is still built, refreshed and reachable.
        self.details = DetailsArea(dashboard, 4, colors, self.panel_font, start_open=False,
                                   on_change=self._details_changed)
        traffic = self.details.add_group("Traffic Analysis")
        detection = self.details.add_group("Detection Details")
        health = self.details.add_group("System Health")

        # ---- LEVEL 2: operational summary and recent activity
        self.create_summary_row(traffic, 0)

        p_vis = self.create_dashboard_panel(traffic, "Traffic activity visualization", 1, 2, height=200)
        chart_caption(p_vis, self.DARK_BLUE, self.TEXT,
                      legend=[(CHART_NORMAL, "Normal"), (CHART_ANOMALY, "Anomaly"), (CHART_SIMULATED, "Simulated*")],
                      x_axis="decision type", y_axis="decisions this session",
                      note="Each bar = how many connections the model scored as that type (number above the bar). "
                           "*Random test feed, only if started with --simulated-feed.",
                      wrap=320).pack(side="bottom", fill="x", padx=6, pady=(0, 4))
        self.traffic_canvas = tk.Canvas(p_vis, bg=self.CELL_BG, highlightthickness=0)
        self.traffic_canvas.pack(fill="both", expand=True, padx=5, pady=5)
        self.draw_traffic_placeholder(self.traffic_canvas)

        p_trend = self.create_dashboard_panel(traffic, "Anomaly trend chart (DR-Score per decision)", 1, 0, height=200, columnspan=2)
        chart_caption(p_trend, self.DARK_BLUE, self.TEXT,
                      legend=[(CHART_NORMAL, "Normal decision"), (CHART_ANOMALY, "Anomaly decision"),
                              (CHART_SIMULATED, "Simulated record"), ("#DFFF00", "Line joins decisions")],
                      x_axis="last 40 decisions, oldest on the left", y_axis="DR-Score (0 to 1)",
                      wrap=650).pack(side="bottom", fill="x", padx=6, pady=(0, 3))
        self.trend_canvas = tk.Canvas(p_trend, bg=self.CELL_BG, highlightthickness=0)
        self.trend_canvas.pack(fill="both", expand=True, padx=5, pady=5)

        # ---- LEVEL 3: details (scroll down)
        self.create_flagged_traffic_table(detection, 0, 0, columnspan=3)

        p_pipe = self.create_dashboard_panel(health, "Live pipeline (capture -> flows -> MAD-GAN -> alerts)", 0, 0,
                                             height=56, columnspan=3)
        self.pipeline_label = tk.Label(p_pipe, text=pipeline_status_text(self.ids, {}), font=("Roboto Condensed", 10),
                                       fg=self.TEXT, bg=self.DARK_BLUE, anchor="w", justify="left")
        self.pipeline_label.pack(fill="both", expand=True, padx=10)
        self.root.after(300, lambda: self._details_changed(self.details))

    def _details_changed(self, details):
        """Scroll only as far as the visible part of the page (collapsed details leave no blank area)."""
        try:
            set_scroll_limit(self.root, details.visible_bottom(self.root) + 40)
        except (tk.TclError, AttributeError):
            pass

    def create_header_controls(self):
        """Monitoring status, interface selector and On/Pause/Off in the page header
        (same widgets, attribute names and callbacks as the former dashboard panels)."""
        old = getattr(self, "header_controls", None)
        if old is not None and old.winfo_exists():
            old.destroy()
        bg = self.HEADER_BG
        small = ("Roboto Condensed", 10)
        hc = tk.Frame(self.header, bg=bg)
        hc.place(x=290, y=6, width=700, height=76)
        self.header_controls = hc

        status_box = tk.Frame(hc, bg=bg)
        status_box.place(x=0, y=0, width=150, height=76)
        titled_row(status_box, "Monitoring", help_for("monitoring status"), bg, self.TEXT, small).pack(anchor="w")
        active = self.app.control_state == "Active"
        self.status_label = tk.Label(status_box, text="ONLINE" if active else "OFFLINE",
                                     fg="#55FF55" if active else "#FF5555", bg=self.DARK_BLUE, font=self.panel_font)
        self.status_label.pack(fill="x", pady=(4, 0), ipady=6)

        iface_box = tk.Frame(hc, bg=bg)
        iface_box.place(x=165, y=0, width=270, height=76)
        titled_row(iface_box, "Interface", help_for("selected interface"), bg, self.TEXT, small).pack(anchor="w")
        iface_panel = tk.Frame(iface_box, bg=self.DARK_BLUE, height=40)
        iface_panel.pack(fill="x", pady=(4, 0))
        iface_panel.pack_propagate(False)
        self.create_interface_selector(iface_panel)

        ctrl_box = tk.Frame(hc, bg=bg)
        ctrl_box.place(x=450, y=0, width=245, height=76)
        titled_row(ctrl_box, "Control", help_for("control actions"), bg, self.TEXT, small).pack(anchor="w")
        add_sound_toggle(ctrl_box, bg, self.TEXT, self.DARK_BLUE, small)
        ctrl_panel = tk.Frame(ctrl_box, bg=self.DARK_BLUE, height=40)
        ctrl_panel.pack(fill="x", pady=(4, 0))
        ctrl_panel.pack_propagate(False)
        self.create_control_actions(ctrl_panel)

    def create_summary_row(self, parent, row):
        """Level-2 session counters (live data only; the evaluation is on Reports)."""
        container = tk.Frame(parent, bg=self.BG)
        container.grid(row=row, column=0, columnspan=3, sticky="nsew", padx=6, pady=5)
        titled_row(container, "Session summary (live)", help_for("session summary"), self.BG, self.TEXT,
                   self.panel_font).pack(fill="x", pady=(0, 3))
        cards = tk.Frame(container, bg=self.BG)
        cards.pack(fill="x")
        self.summary_labels = {}
        for i, (key, title) in enumerate((("packets", "Packets captured"), ("flows", "Connections analysed"),
                                          ("normal", "Normal decisions"), ("anomaly", "Anomalous decisions"))):
            cards.grid_columnconfigure(i, weight=1, uniform="summary")
            card = tk.Frame(cards, bg=self.DARK_BLUE, height=62)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
            card.pack_propagate(False)
            value = tk.Label(card, text="0", font=self.panel_font, fg=self.TEXT, bg=self.DARK_BLUE)
            value.pack(pady=(8, 0))
            tk.Label(card, text=title, font=("Roboto Condensed", 10), fg=self.TEXT, bg=self.DARK_BLUE).pack()
            self.summary_labels[key] = value

    def refresh_summary_row(self):
        labels = getattr(self, "summary_labels", None)
        if not labels:
            return
        m = getattr(self.data_store, "live_metrics", {}) or {}
        s = self.data_store.stats
        values = {"packets": m.get("packets_captured", 0), "flows": m.get("flows_scored", 0),
                  "normal": s.get("normal", 0), "anomaly": s.get("anomaly", 0)}
        for key, label in labels.items():
            if label.winfo_exists():
                label.config(text=f"{int(values[key] or 0):,}",
                             fg=CHART_ANOMALY if key == "anomaly" and values[key] else self.TEXT)

    def create_interface_selector(self, parent):
        container = parent
        self.interface_var = tk.StringVar(value=self.app.selected_interface)

        # Real Npcap interface names (e.g. "Wi-Fi", "Ethernet"); made-up labels
        # such as "wi-fi / WLAN" make scapy fail with "Interface not found".
        interfaces = list_capture_interfaces()
        if self.app.selected_interface not in interfaces:
            interfaces.insert(0, self.app.selected_interface)

        selector = tk.OptionMenu(container, self.interface_var, *interfaces, command=self.update_interface_status)
        selector.configure(font=self.panel_font, bg=self.DARK_BLUE, fg=self.TEXT, activebackground=self.ACTIVE_BLUE, highlightthickness=0, bd=0)
        selector["menu"].configure(font=self.panel_font, bg=self.DARK_BLUE, fg=self.TEXT)
        selector.pack(fill="both", expand=True, padx=6, pady=2)

    def update_interface_status(self, selected_interface):
        if controller.get_state() != "OFF":
            # A running capture can't switch adapters; undo the selection.
            self.interface_var.set(self.app.selected_interface)
            messagebox.showinfo(
                "Monitoring is running",
                "Click Off first, then choose a different interface and click On.",
                parent=self.root,
            )
            return

        self.app.selected_interface = selected_interface
        self.ids.interface = selected_interface
        self.network_status.set(header_text(selected_interface, self.app.control_state))
        # The latest-decision panels belonged to the previous interface: show the empty state
        # until a decision from the new capture arrives (display only).
        self._stale_record = self.data_store.logs[0] if self.data_store.logs else None
        for attr, text in (("dr_score_label", "--"), ("time_label", "--:--:--"), ("result_label", "NO DATA")):
            label = getattr(self, attr, None)
            if label is not None and label.winfo_exists():
                label.config(text=text, fg=self.TEXT)
        try:
            self.refresh_overview_panels(force_device=True)     # device name/IP/MAC of the new interface
        except tk.TclError:
            pass

    def run_sniffer(self):
        """Background thread: live capture, with errors shown in the UI instead of crashing."""
        try:
            self.ids.start_sniffing()
        except Exception as exc:
            controller.set_state("OFF")
            message = str(exc)
            self.root.after(0, lambda: self.on_sniffer_error(message))

    def on_sniffer_error(self, message):
        self.update_control_status("Off")
        messagebox.showerror(
            "Live capture failed",
            f"Could not capture on '{self.ids.interface}':\n\n{message}\n\n"
            "Pick another interface and click On again. Npcap must be installed.",
            parent=self.root,
        )

    def create_control_actions(self, parent):
        container = parent        # header panel (create_header_controls)
        btn_frame = tk.Frame(container, bg=self.DARK_BLUE)
        btn_frame.pack(expand=True)

        self.control_buttons = {}
        for action in ("On", "Pause", "Off"):
            btn = tk.Button(btn_frame, text=action, font=self.panel_font, bg=self.DARK_BLUE, fg=self.TEXT, bd=0, padx=10, command=lambda a=action: self.update_control_status(a))
            btn.pack(side="left", padx=2)
            self.control_buttons[action] = btn

        # app.control_state holds a state ("Active"/"Paused"/"Off"); map it back to the
        # button action so the header, the status panel and the highlighted button agree.
        self.update_control_status({"Active": "On", "Paused": "Pause"}.get(self.app.control_state, "Off"))

    def update_control_status(self, action):
        states = {"On": "Active", "Pause": "Paused", "Off": "Off"}
        self.app.control_state = states.get(action, "Active")
        self.network_status.set(header_text(self.interface_var.get(), self.app.control_state))

        if action == "On" and replay_source.replay_running():
            messagebox.showinfo("TON_IoT replay is running",
                                "Stop the replay first. Live capture and replay are kept apart so "
                                "replayed records are never mixed with live decisions.", parent=self.root)
            return
        if action == "On":
            if controller.get_state() == "OFF":
                self.ids.interface = self.app.selected_interface
                threading.Thread(target=self.run_sniffer, daemon=True).start()
            else:
                controller.set_state("ON")
            if hasattr(self, 'status_label'):
                self.status_label.config(text="ONLINE", fg="#55FF55")
        elif action == "Pause":
            controller.set_state("PAUSED")
            if hasattr(self, 'status_label'):
                self.status_label.config(text="PAUSED", fg="#FFC107")
        else:
            controller.set_state("OFF")
            if hasattr(self, 'status_label'):
                self.status_label.config(text="OFFLINE", fg="#FF5555")

        for button_action, button in self.control_buttons.items():
            button.configure(bg=self.ACTIVE_BLUE if button_action == action else self.DARK_BLUE)
        try:
            self.refresh_overview_panels()
        except tk.TclError:
            pass

    def create_dashboard_panel(self, parent, title, row, column, height=100, columnspan=1):
        container = tk.Frame(parent, bg=self.BG)
        container.grid(row=row, column=column, columnspan=columnspan, sticky="nsew", padx=6, pady=5)

        # Title with a "(?)" tooltip when help_texts.py has an explanation for it.
        titled_row(container, title, help_for(title), self.BG, self.TEXT, self.panel_font).pack(fill="x", pady=(0, 3))
        panel = tk.Frame(container, bg=self.DARK_BLUE, height=height)
        panel.pack(fill="x")
        panel.pack_propagate(False)
        return panel

    def create_anomaly_table(self, parent, row, column, columnspan=1):
        container = tk.Frame(parent, bg=self.BG)
        container.grid(row=row, column=column, columnspan=columnspan, sticky="nsew", padx=6, pady=8)

        head = tk.Frame(container, bg=self.BG)
        head.pack(fill="x", pady=(0, 3))
        tk.Label(head, text="Recent confirmed alerts (most urgent first; click a row for details)", bg=self.BG,
                 fg=self.TEXT, font=self.panel_font).pack(side="left")
        tk.Button(head, text="Open Alert Center", command=self.open_alert_center, bg=self.DARK_BLUE, fg=self.TEXT,
                  activebackground=self.ACTIVE_BLUE, bd=0, padx=10, pady=2, cursor="hand2",
                  font=("Roboto Condensed", 10, "bold")).pack(side="right")

        outer_frame = tk.Frame(container, bg=self.DARK_BLUE, height=172)
        outer_frame.pack(fill="both", expand=True)
        outer_frame.pack_propagate(False)

        self.anomaly_canvas = tk.Canvas(outer_frame, bg=self.DARK_BLUE, highlightthickness=0)
        self.anomaly_canvas.pack(side="left", fill="both", expand=True)
        place_help(outer_frame, help_for("confirmed alerts") +
                   "\n\nColumns: Timestamp = last update of the alert; Anomaly Type = the suspected category "
                   "(\"Possible ...\", never a confirmed attack) and its evidence strength, or \"Unclassified "
                   "Anomaly\" when the evidence is insufficient; Anomaly Name = the pattern seen; click a row for "
                   "the observations behind it. Urgency / DR-Score = the alert's urgency (it already includes the "
                   "severity) with its highest DR-Score; Anomaly Description = the pattern seen and its evidence; "
                   "MAC Address = the source device's MAC, shown only when captured "
                   "frames or this PC's ARP table identify it unambiguously on the local network, otherwise "
                   "\"Unavailable\" (internet sources arrive with the router's MAC, so none is shown); IP Address = "
                   "the alert's source IP; Suggested Action = what to check, based on the evidence. The severity "
                   "and full cause are in the Alert Center and the reports.", x=1010, y=2, bg=self.DARK_BLUE)

        scrollbar = tk.Scrollbar(outer_frame, orient="vertical", command=self.anomaly_canvas.yview)
        scrollbar.pack(side="right", fill="y")
        self.anomaly_canvas.configure(yscrollcommand=scrollbar.set)
        self.anomaly_canvas.bind("<Configure>", lambda event: self.draw_anomaly_table(self.anomaly_canvas, event.width, event.height))
        self.anomaly_canvas.bind("<Button-1>", self.show_alert_details)

    def show_alert_details(self, event):
        """Details view for a confirmed alert (v2): full cause, evidence and model values."""
        alerts = getattr(self, "_shown_alerts", [])
        cy = self.anomaly_canvas.canvasy(event.y)
        rows = [i for i, (top, bottom) in enumerate(getattr(self, "_alert_row_bounds", [])) if top <= cy < bottom]
        if not rows or rows[0] >= len(alerts):
            return
        a = alerts[rows[0]]
        # Open the alert in the Alert Center (full explanation, urgency reasons, evidence)
        win = self.open_alert_center()
        try:
            win.select_alert(a.get("id"))
        except Exception:
            messagebox.showinfo(f"Alert #{a.get('id')}: {a.get('anomaly_name', '')}", explain_alert(a),
                                parent=self.root)

    def open_alert_center(self, level=None):
        """Alert Center window: all kept alerts, urgency badges, filter by level, explanations."""
        colors = {"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT}
        return open_alert_center(self.root, lambda: list(getattr(self.data_store, "alerts", [])), colors, level)

    def draw_anomaly_table(self, canvas, width, height):
        canvas.delete("all")
        v2 = getattr(self.ids, "PIPELINE", "v1") == "v2"
        if v2:
            # 2026-12-10 (owner request): Severity removed (urgency already ranks it; DR-Score is shown
            # under the urgency), Anomaly Name + Cause merged into Anomaly Description, IP beside the MAC.
            headers = ["Urgency / DR-Score", "Timestamp", "Anomaly Type", "Anomaly Description", "MAC Address",
                       "IP Address", "Suggested Action"]
            col_widths = [width * 0.10, width * 0.10, width * 0.13, width * 0.22, width * 0.12, width * 0.10,
                          width * 0.23]
        else:
            headers = ["Timestamp", "Anomaly Type", "Anomaly Name", "Severity / DR-Score", "Suggested Action"]
            col_widths = [width * 0.15, width * 0.16, width * 0.17, width * 0.15, width * 0.37]

        header_height, row_height = (34 if v2 else 26), 48   # v2 headers may wrap to two lines
        x = 0
        for idx, title in enumerate(headers):
            # headers wrap inside their own column, so they never run into the next one at narrow widths
            canvas.create_text(x + 8, header_height / 2, text=title, anchor="w", fill=self.TEXT,
                               width=max(col_widths[idx] - 12, 30),
                               font=("Roboto Condensed", 10 if v2 else 11, "bold"))
            x += col_widths[idx]

        canvas.create_line(0, header_height, width, header_height, fill=self.GRID_LINE, width=1)

        if v2:
            # Redesigned pipeline: deduplicated alerts (one per incident), not raw per-flow rows.
            # most urgent first, then newest activity (an alert's timestamp is its latest update)
            self._shown_alerts = sort_by_urgency(getattr(self.data_store, "alerts", []))[:3]
            y = header_height
            self._alert_row_bounds = []
            if not self._shown_alerts:
                canvas.create_text(8, y + 20, anchor="w", fill=self.TEXT, font=("Roboto Condensed", 10),
                                   text="No confirmed alerts yet (per-flow decisions are in the tables below).")
            for a in self._shown_alerts:
                level = urgency_level(a)
                cause = str(a.get("cause", ""))
                short_cause = cause.split(". ")[0] + ("." if ". " in cause else "")
                cells = [[(URGENCY_BADGES[level].replace(" ", "\n", 1), URGENCY_COLORS[level]),
                          (f"DR-Score {float(a['dr_score']):.2f}", URGENCY_COLORS[level])],
                         [(str(a["timestamp"]).replace(" ", "\n", 1), "#FF5555")],
                         [(category_cell(a), "#FF5555")],
                         # Anomaly Description = pattern name + its evidence (cause)
                         [(a["anomaly_name"], "#FF5555"), (short_cause, self.TEXT)],
                         [(a.get("src_mac") or "Unavailable", self.TEXT)],
                         [(a.get("src_ip") or "Unavailable", self.TEXT)],
                         [(a["suggested_action"], self.TEXT)]]
                bottom = y + 20
                for i, parts in enumerate(cells):
                    top = y + 5
                    for text, color in parts:
                        item = canvas.create_text(sum(col_widths[:i]) + 8, top, text=text, anchor="nw", fill=color,
                                                  width=max(col_widths[i] - 14, 40), font=("Roboto Condensed", 10))
                        top = canvas.bbox(item)[3] + 2
                        bottom = max(bottom, canvas.bbox(item)[3])
                # row height follows its tallest wrapped cell, so long suggestions never overlap the next row
                self._alert_row_bounds.append((y, bottom + 6))
                y = bottom + 6
                canvas.create_line(0, y, width, y, fill=self.GRID_LINE, width=1)
            canvas.configure(scrollregion=(0, 0, width, max(height, y)))
            return

        anomaly_logs = [log for log in self.data_store.logs if "ANOMALY" in str(log[1]).upper()][:3]

        y = header_height
        for log_tuple in anomaly_logs:
            # Log records are (timestamp, label, score[, log_entry])
            ts, label, score = log_tuple[:3]
            # v1 has no grouped incident evidence: the type is honestly "unclassified"
            a_type = category_cell({}) if str(label).upper() == "ANOMALY" else "-"
            for i, text in enumerate([str(ts), a_type, str(label),
                                      f"{severity_from_log(log_tuple) or '-'}\n(DR-Score {score})"]):
                canvas.create_text(sum(col_widths[:i]) + 8, y + (row_height / 2), text=text, anchor="w",
                                   fill="#FF5555", width=max(col_widths[i] - 14, 40), font=("Roboto Condensed", 10))
            # Suggested Action: its own column, same readable size as the others, wrapped within the column
            canvas.create_text(sum(col_widths[:4]) + 8, y + (row_height / 2), text=suggested_action(log_tuple),
                               anchor="w", fill=self.TEXT, width=max(col_widths[4] - 16, 60),
                               font=("Roboto Condensed", 10))
            y += row_height
            canvas.create_line(0, y, width, y, fill=self.GRID_LINE, width=1)

        canvas.configure(scrollregion=(0, 0, width, max(height, y)))

    def create_flagged_traffic_table(self, parent, row, column, columnspan=1):
        container = tk.Frame(parent, bg=self.BG)
        container.grid(row=row, column=column, columnspan=columnspan, sticky="nsew", padx=6, pady=5)

        titled_row(container, "Flagged network traffic",
                   help_for("flagged network traffic") + "\n\nColumns: Timestamp = when the connection was scored; "
                   "Status = the model's decision; DR-Score = discrimination and reconstruction score of that "
                   "connection (displayed; severity levels come from the anomaly score).",
                   self.BG, self.TEXT, self.panel_font).pack(fill="x", pady=(0, 3))
        table_frame = tk.Frame(container, bg=self.DARK_BLUE, height=140)
        table_frame.pack(fill="both", expand=True)
        table_frame.pack_propagate(False)

        self.flagged_canvas = tk.Canvas(table_frame, bg=self.CELL_BG, highlightthickness=0)
        self.flagged_canvas.pack(fill="both", expand=True, padx=8, pady=8)
        self.flagged_canvas.bind("<Configure>", lambda event: self.draw_flagged_table(self.flagged_canvas, event.width, event.height))

    def draw_flagged_table(self, canvas, width, height):
        canvas.delete("all")
        columns = ["Timestamp", "Status", "DR-Score"]
        col_w = width / len(columns)
        header_h, row_h = 28, 24

        canvas.create_rectangle(0, 0, width, header_h, fill=self.DARK_BLUE, outline="")
        for idx, title in enumerate(columns):
            canvas.create_text(idx * col_w + 8, header_h / 2, text=title, anchor="w", fill=self.TEXT, font=("Roboto Condensed", 11, "bold"))

        for r_idx, row in enumerate(self.data_store.logs[:4]):
            y_center = header_h + (r_idx * row_h) + (row_h / 2)
            for c_idx, val in enumerate(row[:len(columns)]):
                text_str = str(val)
                fill_color = "#FF5555" if "ANOMALY" in text_str.upper() else self.TEXT
                canvas.create_text(c_idx * col_w + 8, y_center, text=text_str, anchor="w", fill=fill_color, font=("Roboto Condensed", 10))

        canvas.create_line(0, header_h, width, header_h, fill=self.GRID_LINE, width=1)

    def draw_traffic_placeholder(self, canvas):
        """Decision counts for this session (simulated feed shown separately)."""
        draw_bar_chart(canvas, *decision_count_bars(self.data_store.stats),
                       empty_text="No decisions yet - click On")

    def refresh_live_panels(self):
        if hasattr(self, "pipeline_label") and self.pipeline_label.winfo_exists():
            self.pipeline_label.config(text=pipeline_status_text(self.ids, getattr(self.data_store, "live_metrics", {})))
        decisions = session_decisions(self.data_store, limit=40)
        if hasattr(self, "trend_canvas") and self.trend_canvas.winfo_exists():
            draw_line_chart(self.trend_canvas, [d[2] for d in decisions], y_max=1.0,
                            markers=[CHART_ANOMALY if d[3] else (CHART_SIMULATED if d[4] else CHART_NORMAL)
                                     for d in decisions],
                            empty_text="No decisions yet")
        if hasattr(self, "traffic_canvas") and self.traffic_canvas.winfo_exists():
            self.draw_traffic_placeholder(self.traffic_canvas)
        self.refresh_summary_row()
        self.refresh_overview_panels()

        anomalies = [d for d in decisions if d[3]]
        if hasattr(self, "active_alert_label"):
            stats = self.data_store.stats
            text = f"{stats.get('anomaly', 0)} ANOMALY DECISIONS"
            if getattr(self.ids, "PIPELINE", "v1") == "v2":
                text = (f"{len(getattr(self.data_store, 'alerts', []))} CONFIRMED ALERTS\n"
                        f"({stats.get('anomaly', 0)} anomalous flow decisions)")
            if stats.get("replay_anomaly", 0):
                text += f"\n(+{stats['replay_anomaly']} on TON_IoT replay)"
            self.active_alert_label.config(text=text, fg=CHART_ANOMALY if anomalies else self.TEXT)
        if hasattr(self, "realtime_alert_label"):
            alerts = getattr(self.data_store, "alerts", []) if getattr(self.ids, "PIPELINE", "v1") == "v2" else []
            if alerts:
                a = alerts[0]
                self.realtime_alert_label.config(
                    text=f"LATEST ALERT #{a['id']} [{urgency_level(a).upper()} URGENCY]: "
                         f"{a.get('anomaly_type', UNCLASSIFIED_TYPE)} "
                         f"(evidence: {a.get('evidence_strength', UNCLASSIFIED_STRENGTH).lower()}) - "
                         f"{a['anomaly_name']} {a['src_ip']} -> {a['dst_ip']} at {a['timestamp']} "
                         f"(DR-Score {a['dr_score']:.2f}, {a['anomalous_flows']} anomalous flows)", fg=CHART_ANOMALY)
            elif getattr(self.ids, "PIPELINE", "v1") == "v2":
                self.realtime_alert_label.config(text="NO CONFIRMED ALERTS", fg=CHART_NORMAL)
            elif anomalies:
                ts, label, score, _, _ = anomalies[-1]
                self.realtime_alert_label.config(text=f"LATEST ANOMALY: {label} at {ts} (DR-Score {score:.2f})", fg=CHART_ANOMALY)
            else:
                self.realtime_alert_label.config(text="NO REAL-TIME ALERTS", fg=CHART_NORMAL)

    def refresh_overview_panels(self, force_device=False):
        """Urgency summary counts and the 'This device' panel (display only)."""
        summary = getattr(self, "urgency_summary", None)
        if summary is not None and summary.winfo_exists():
            alerts = getattr(self.data_store, "alerts", []) if getattr(self.ids, "PIPELINE", "v1") == "v2" else []
            summary.update_counts(alerts)
        panel = getattr(self, "device_panel", None)
        if panel is not None and panel.winfo_exists():
            panel.update_device(self.app.selected_interface, self.app.control_state, force=force_device)

    def start_realtime_updates(self):
        if self.app.current_page is self or self.app.current_page is None:
            try:
                self.refresh_live_panels()
            except tk.TclError:
                pass
        if (self.app.control_state == "Active" and self.data_store.logs
                and self.data_store.logs[0] is not getattr(self, "_stale_record", None)):
            latest_ts, latest_label, latest_score = self.data_store.logs[0][:3]
            if hasattr(self, 'dr_score_label'):
                self.dr_score_label.config(text=str(latest_score))
            if hasattr(self, 'time_label'):
                self.time_label.config(text=str(latest_ts))
            if hasattr(self, 'result_label'):
                is_anomaly = "ANOMALY" in str(latest_label).upper()
                text = "ANOMALY DETECTED" if is_anomaly else "NORMAL TRAFFIC"
                if str(latest_label).upper().startswith("REPLAY"):
                    text = "REPLAY: " + ("ANOMALY" if is_anomaly else "NORMAL")
                self.result_label.config(text=text, fg="#FF5555" if is_anomaly else "#55FF55")
                # New live anomaly decision: repeating alarm (>= 3 s) and the panel blinks
                # (emergency_alerts.py). Replay and simulated records never trigger it.
                latest = self.data_store.logs[0]
                if latest is not getattr(self, "_alarm_last_record", None):
                    self._alarm_last_record = latest
                    if str(latest_label).upper() == "ANOMALY":
                        try:
                            emergency_notifier.detection_alarm([self.result_panel, self.result_label])
                        except Exception as exc:          # notification only; never stop the refresh
                            print(f"[!] Detection alarm skipped: {exc}")

            if hasattr(self, 'flagged_canvas') and self.flagged_canvas.winfo_exists():
                self.draw_flagged_table(self.flagged_canvas, self.flagged_canvas.winfo_width(), self.flagged_canvas.winfo_height())
            if hasattr(self, 'anomaly_canvas') and self.anomaly_canvas.winfo_exists():
                self.draw_anomaly_table(self.anomaly_canvas, self.anomaly_canvas.winfo_width(), self.anomaly_canvas.winfo_height())

        try:
            self.check_new_alerts()
        except Exception as exc:       # notification only; never stop the refresh loop
            print(f"[!] Alert sound check skipped: {exc}")
        self.root.after(1000, self.start_realtime_updates)

    def check_new_alerts(self):
        """Audible notification for new confirmed alerts (alert_sound.py; notification only).
        v2: once per new incident alert in data_store.alerts (an incident that grows or changes
        pattern keeps its alert, so it never sounds again). v1 has no incidents: new live ANOMALY
        decisions, merged by the notifier's interval. Replay and simulated records never sound;
        alerts that already existed when this page started are not announced."""
        first = not getattr(self, "_sound_primed", False)
        self._sound_primed = True
        if getattr(self.ids, "PIPELINE", "v1") == "v2":
            # Emergency notification by urgency (emergency_alerts.py): once per new confirmed alert;
            # incident updates and alerts that existed before this page started are not announced.
            for a in reversed(list(getattr(self.data_store, "alerts", []))):   # oldest first
                if first:
                    emergency_notifier.mark_seen(a)
                else:
                    emergency_notifier.handle_alert(a, root=self.root.winfo_toplevel())
            return
        logs = list(self.data_store.logs)
        last = getattr(self, "_sound_last_log", None)
        self._sound_last_log = logs[0] if logs else None
        if first:
            return
        for rec in logs:
            if rec is last:
                break
            if str(rec[1]).upper() == "ANOMALY":       # live v1 decision (not REPLAY / SIMULATED)
                alert_notifier.notify(None)


# =============================================================
# REPORTS PAGE
# =============================================================

class CyberSentryReports:
    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    CELL_BG = "#061827"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"

    def __init__(self, parent, app):
        self.app = app
        self.root = create_scrollable_page(parent, self.BG)
        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-18)

        self.build_ui()

    def build_ui(self):
        self.create_header()
        self.create_sidebar()
        self.create_top_buttons()
        self.create_confusion_matrix()
        self.create_metrics()
        self.create_logs_table()
        make_responsive(self.root)

    def create_header(self):
        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
        if logo_path.exists():
            logo_image = Image.open(logo_path)
            scale = min(600 / logo_image.width, 200 / logo_image.height)
            new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
            logo_image = logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image)

            tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0).place(x=10, y=(86 - new_h) // 2)

        self.network_status = tk.StringVar(value=header_text(self.app.selected_interface, self.app.control_state))
        tk.Label(header, textvariable=self.network_status, bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

    def on_show(self):
        """Called by the app each time this page is brought to the front."""
        self.network_status.set(header_text(self.app.selected_interface, self.app.control_state))
        self.on_show_refresh()

    def create_sidebar(self):
        self.sidebar, self.sidebar_buttons = build_sidebar(self.root, self.app, "Reports", self.text_font)

    def create_top_buttons(self):
        button_data = [("Generate Report", self.generate_report), ("Export PDF", self.export_pdf),
                       ("Export CSV", self.export_csv), ("Report Status", self.report_status),
                       ("TON_IoT Replay", self.open_replay)]  # "...Demo" was clipped by the button width
        start_x, start_y = 312, 110
        btn_w, btn_h, gap = 203, 72, 15

        for index, (text, command) in enumerate(button_data):
            x = start_x + index * (btn_w + gap)
            tk.Button(self.root, text=text, font=self.text_font, bg=self.DARK_BLUE, fg=self.TEXT, bd=0,
                      cursor="hand2", command=command).place(x=x, y=start_y, width=btn_w, height=btn_h)

    def create_confusion_matrix(self):
        # Offline evaluation only: the live session has no ground-truth labels.
        self.evaluation, self.evaluation_info = load_test_evaluation()
        titled_row(self.root, "Confusion Matrix - labelled TON_IoT test split (offline evaluation)",
                   help_for("confusion matrix") + "\n\n" + help_for("evaluation metrics"),
                   self.BG, self.TEXT, self.text_font).place(x=315, y=198)

        panel = tk.Frame(self.root, bg=self.DARK_BLUE)
        panel.place(x=312, y=230, width=1075, height=180)

        tk.Label(panel, text="Predicted: Normal", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=280, y=12)
        tk.Label(panel, text="Predicted: Anomaly", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=610, y=12)

        self.matrix_labels = []
        for (x, y), text in zip([(235, 45), (605, 45), (235, 105), (605, 105)], confusion_cell_texts(self.evaluation)):
            cell = tk.Frame(panel, bg=self.CELL_BG)
            cell.place(x=x, y=y, width=365, height=55)
            label = tk.Label(cell, text=text, bg=self.CELL_BG, fg=self.TEXT, font=self.text_font)
            label.place(relx=0.5, rely=0.5, anchor="center")
            self.matrix_labels.append(label)

        tk.Label(panel, text="Actual: Normal", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=90, y=72, anchor="w")
        tk.Label(panel, text="Actual: Anomaly", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=80, y=132, anchor="w")

        source = self.evaluation_info["source_line"] if self.evaluation else self.evaluation_info.replace("\n", "  ")
        tk.Label(panel, text=source, bg=self.DARK_BLUE, fg=self.TEXT if self.evaluation else "#FFC107",
                 font=self.small_text_font, anchor="w").place(x=10, y=160, width=1055, height=20)

    def create_metrics(self):
        values = metric_texts(self.evaluation)
        metric_cards = [("Accuracy", 315, 425), ("Precision", 675, 425), ("Recall", 1035, 425), ("F1-Score", 315, 615), ("ROC-AUC", 675, 615)]
        for text, x, y in metric_cards:
            card = tk.Frame(self.root, bg=self.DARK_BLUE)
            card.place(x=x, y=y, width=350, height=180)
            tk.Label(card, text=values[text], bg=self.DARK_BLUE, fg=self.TEXT, font=("Roboto Condensed", 26, "bold")).place(relx=0.5, y=75, anchor="center")
            tk.Label(card, text=text if text != "Recall" else "Recall (Detection Rate)", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(relx=0.5, y=150, anchor="center")

        fpr_card = tk.Frame(self.root, bg=self.DARK_BLUE)
        fpr_card.place(x=1035, y=615, width=350, height=180)
        tk.Label(fpr_card, text=values["FPR/FNR"], bg=self.DARK_BLUE, fg=self.TEXT, font=("Roboto Condensed", 15, "bold")).place(relx=0.5, y=75, anchor="center")
        tk.Label(fpr_card, text="False Positive / Negative Rate", bg=self.DARK_BLUE, fg=self.TEXT, font=self.small_text_font).place(relx=0.5, y=150, anchor="center")
        # "(?)" in the top-right corner of each metric card
        for key, x, y in [("accuracy", 315, 425), ("precision", 675, 425), ("recall", 1035, 425),
                          ("f1-score", 315, 615), ("roc-auc", 675, 615), ("fpr/fnr", 1035, 615)]:
            place_help(self.root, help_for(key), x=x + 318, y=y + 6, bg=self.DARK_BLUE)

    def create_logs_table(self):
        """Reports = evaluation only (2026-11-24): offline detection by traffic type, from the same
        VERIFIED evaluation file as the confusion matrix. Live counts are on Dashboard/Visualization
        and are still included in the PDF/CSV exports."""
        titled_row(self.root, "Detection by traffic type - offline TON_IoT test split",
                   help_for("per-type detection"), self.BG, self.TEXT, self.text_font).place(x=315, y=813)
        table = tk.Frame(self.root, bg=self.DARK_BLUE)
        table.place(x=315, y=850, width=1072, height=125)
        per_type = (self.evaluation or {}).get("per_type", {}) if self.evaluation else {}
        if not per_type:
            tk.Label(table, text="Not available: no VERIFIED offline evaluation file.", bg=self.DARK_BLUE,
                     fg="#FFC107", font=self.small_text_font).pack(expand=True)
            return
        for col in range(5):
            table.grid_columnconfigure(col, weight=1, uniform="pertype")
        for i, (name, v) in enumerate(sorted(per_type.items())):
            cell = tk.Frame(table, bg=self.CELL_BG)
            cell.grid(row=i // 5, column=i % 5, sticky="nsew", padx=4, pady=4)
            table.grid_rowconfigure(i // 5, weight=1)
            colour = "#FF5555" if name == "normal" else self.TEXT
            tk.Label(cell, text=f"{name}: {v['flagged_rate'] * 100:.2f}% flagged", bg=self.CELL_BG, fg=colour,
                     font=("Roboto Condensed", 12, "bold")).pack(pady=(6, 0))
            tk.Label(cell, text=f"n = {v['n']:,}" + ("  (false positive rate)" if name == "normal" else ""),
                     bg=self.CELL_BG, fg=self.TEXT, font=("Roboto Condensed", 10)).pack()

    def draw_session_table(self):
        canvas = self.session_canvas
        canvas.delete("all")
        summary = report_export.session_summary(data_store)
        canvas.create_text(8, 12, anchor="w", fill=self.TEXT, font=("Roboto Condensed", 11, "bold"),
                           text=f"Live normal: {summary['normal']}    Live anomaly: {summary['anomaly']}    "
                                f"Simulated (not model output): {summary['simulated']}    "
                                f"Replay: {summary['replay_normal']} normal / {summary['replay_anomaly']} anomaly")
        for i, rec in enumerate(report_export.session_records(data_store)[:3]):
            color = CHART_ANOMALY if "ANOMALY" in rec["classification"] and rec["source"] != "SIMULATED" else self.TEXT
            canvas.create_text(8, 38 + i * 24, anchor="w", fill=color, font=("Roboto Condensed", 10),
                               text=f"{rec['timestamp']}   {rec['classification']:<22} DR {rec['dr_score']:<7} [{rec['source']}]  {rec['details'][:80]}")

    def on_show_refresh(self):
        if hasattr(self, "session_canvas") and self.session_canvas.winfo_exists():
            self.draw_session_table()

    def generate_report(self):
        """Reload the offline evaluation file and live-session numbers."""
        for widget in list(self.root.winfo_children()):
            widget.destroy()
        self.build_ui()
        messagebox.showinfo("Report refreshed",
                            self.evaluation_info["source_line"] if self.evaluation else self.evaluation_info,
                            parent=self.root)

    def _export(self, extension, writer):
        # Panel recommendation 5: the user chooses the report contents first.
        device_rows = device_info.device_summary(self.app.selected_interface, self.app.control_state)
        sections = ask_sections(self.root, extension, report_export.available_sections(data_store, device_rows),
                                colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT})
        if not sections:
            return
        path = filedialog.asksaveasfilename(
            parent=self.root, defaultextension=f".{extension}",
            initialfile=os.path.basename(report_export.default_report_path(extension)),
            filetypes=[(extension.upper(), f"*.{extension}")])
        if not path:
            return
        try:
            writer(path, data_store, interface=self.app.selected_interface, generated_by="dashboard.py",
                   sections=sections, device_rows=device_rows, user=getattr(self.app, "current_user", None))
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)
            return
        messagebox.showinfo("Export complete", f"Saved {path}", parent=self.root)

    def open_replay(self):
        """Labelled TON_IoT replay window (real model inference, ground truth shown separately)."""
        from replay_demo import open_replay_window

        def pipeline():
            page = self.app.page_instances.get("dashboard")
            ids = getattr(page, "ids", None)
            return getattr(getattr(ids, "detector", None), "pipeline", None)

        open_replay_window(self.root, pipeline_provider=pipeline,
                           live_running=lambda: controller.get_state() != "OFF")

    def export_pdf(self):
        self._export("pdf", report_export.export_pdf)

    def export_csv(self):
        self._export("csv", report_export.export_csv)

    def report_status(self):
        summary = report_export.session_summary(data_store)
        offline = (f"{self.evaluation_info['source_line']}\nDataset {self.evaluation_info['dataset']} "
                   f"(sha256 {self.evaluation_info['dataset_sha256']}...)" if self.evaluation else self.evaluation_info)
        messagebox.showinfo("Report Status",
                            f"Live session: {summary['normal']} normal, {summary['anomaly']} anomaly decisions, "
                            f"{summary['simulated']} simulated records.\n"
                            f"TON_IoT replay: {summary['replay_normal']} normal, {summary['replay_anomaly']} anomaly "
                            f"decisions.\n\nOffline evaluation:\n{offline}",
                            parent=self.root)


# =============================================================
# VISUALIZATION PAGE
# =============================================================

class CyberSentryVisualization:
    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"
    ACCENT = "#DFFF00"

    def __init__(self, parent, app):
        self.app = app
        self.root = create_scrollable_page(parent, self.BG)
        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-16)

        self.build_ui()

    def build_ui(self):
        self.create_header()
        self.create_sidebar()
        self.create_top_buttons()
        self.create_visualization_panels()
        make_responsive(self.root)

    def create_header(self):
        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
        if logo_path.exists():
            logo_image = Image.open(logo_path)
            scale = min(600 / logo_image.width, 200 / logo_image.height)
            new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
            logo_image = logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image)

            tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0).place(x=10, y=(86 - new_h) // 2)

        self.network_status = tk.StringVar(value=header_text(self.app.selected_interface, self.app.control_state))
        tk.Label(header, textvariable=self.network_status, bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

    def on_show(self):
        """Called by the app each time this page is brought to the front."""
        self.network_status.set(header_text(self.app.selected_interface, self.app.control_state))

    def create_sidebar(self):
        self.sidebar, self.sidebar_buttons = build_sidebar(self.root, self.app, "Visualization", self.text_font)

    def create_top_buttons(self):
        tk.Button(self.root, text="Severity Legend", font=self.text_font, bg=self.DARK_BLUE, fg=self.TEXT, bd=0, cursor="hand2", command=self.open_severity_legend).place(x=312, y=110, width=500, height=80)
        place_help(self.root, help_for("severity legend"), x=822, y=138, bg=self.BG)

    # Legend and axis captions (colours match the drawing code in refresh_charts()).
    CHART_INFO = {
        "dr": dict(legend=[(CHART_NORMAL, "Normal decision"), (CHART_ANOMALY, "Anomaly decision"),
                           (CHART_SIMULATED, "Simulated record"), ("#DFFF00", "Line joins decisions")],
                   x_axis="last 40 decisions, oldest on the left", y_axis="DR-Score (0 to 1)",
                   note="Each dot is one scored connection."),
        "timeline": dict(legend=[(CHART_NORMAL, "Normal decisions"), (CHART_ANOMALY, "Anomaly decisions")],
                         x_axis="minute (HH:MM), last 10 minutes with decisions; two bars per minute",
                         y_axis="number of decisions in that minute",
                         note="Simulated test-feed records are not included."),
        "severity": dict(legend=[(c, n) for n, _, c in SEVERITY_BANDS],
                         x_axis="severity level", y_axis="number of flagged decisions at that level",
                         note="Only flagged (anomalous) decisions have a severity: how far the anomaly score "
                              "is above the trained threshold. It never changes a decision."),
        "traffic": dict(legend=[("#2385C6", "Scored connections")],
                        x_axis="protocol", y_axis="connections among the last 100 live decisions",
                        note="Live decisions only (replay and simulated records excluded), normal and anomalous "
                             "together. Session totals are on the Dashboard; evaluation results on Reports."),
    }

    def create_visualization_panels(self):
        self.charts = {}
        for key, title, x, y in [
            ("dr", "DR-Score Graph (last 40 decisions)", 312, 225),
            ("timeline", "Timeline Chart (decisions per minute)", 830, 225),
            ("severity", "Anomaly Severity (flagged decisions, from the anomaly score)", 312, 570),
            ("traffic", "Protocol distribution (live)", 830, 590)
        ]:
            if key == "severity":
                y = 590
            titled_row(self.root, title, help_for(title), self.BG, self.TEXT, self.small_text_font).place(x=x, y=y - 24)
            panel = tk.Frame(self.root, bg=self.DARK_BLUE)
            panel.place(x=x, y=y, width=500, height=320)
            tk.Frame(panel, bg=self.ACCENT).place(x=0, y=0, width=5, height=320)
            canvas = tk.Canvas(panel, bg=self.DARK_BLUE, highlightthickness=0)
            canvas.place(x=10, y=6, width=484, height=232)
            chart_caption(panel, self.DARK_BLUE, self.TEXT, wrap=470,
                          **self.CHART_INFO[key]).place(x=12, y=242, width=482, height=76)
            self.charts[key] = canvas
        self.root.after(200, self.refresh_charts)

    def refresh_charts(self):
        """Redraw from data_store every 2 s while this page is visible."""
        try:
            if self.app.current_page is self or self.app.current_page is None:
                decisions = session_decisions(data_store, limit=40)
                draw_line_chart(self.charts["dr"], [d[2] for d in decisions], y_max=1.0,
                                markers=[CHART_ANOMALY if d[3] else (CHART_SIMULATED if d[4] else CHART_NORMAL)
                                         for d in decisions])

                per_min = decisions_per_minute(data_store)
                labels, values, colors = [], [], []
                for minute, (n, a) in per_min.items():
                    labels += [minute, ""]
                    values += [n, a]
                    colors += [CHART_NORMAL, CHART_ANOMALY]
                draw_bar_chart(self.charts["timeline"], labels, values, colors)

                sev = severity_counts(data_store)
                draw_bar_chart(self.charts["severity"], list(sev), list(sev.values()),
                               [c for _, _, c in SEVERITY_BANDS], empty_text="No anomaly decisions yet")

                protos = protocol_counts(data_store)
                draw_bar_chart(self.charts["traffic"], list(protos), list(protos.values()),
                               ["#2385C6"] * len(protos), empty_text="No live decisions yet")
        except tk.TclError:
            return  # page destroyed
        self.root.after(2000, self.refresh_charts)

    def open_severity_legend(self):
        popup = tk.Toplevel(self.root)
        popup.title("Severity Legend")
        popup.geometry("460x380")
        popup.resizable(False, False)
        popup.configure(bg=self.BG)

        tk.Label(popup, text="Severity Legend", bg=self.BG, fg=self.TEXT, font=self.text_font).place(x=25, y=25)
        lower = 0.0
        for idx, (name, upper, color) in enumerate(SEVERITY_BANDS):
            y = 85 + (idx * 50)
            tk.Frame(popup, bg=color).place(x=30, y=y, width=28, height=28)
            span = (f"above threshold by {lower:.3f} - {upper:.3f}" if upper != float("inf")
                    else f"above threshold by {lower:.3f} or more")
            tk.Label(popup, text=f"{name}  ({span})", bg=self.BG,
                     fg=self.TEXT, font=self.small_text_font).place(x=75, y=y + 2)
            lower = upper
        tk.Label(popup, text="Severity applies only to flagged events. It is how far the\n"
                             "anomaly score is above the trained threshold (cut-offs from the\n"
                             "validation split). The DR-Score is displayed separately.",
                 bg=self.BG, fg=self.TEXT, font=self.small_text_font, justify="left").place(x=30, y=290)


# =============================================================
# DETECTION ENVIRONMENT PAGE (optional heavy network environment)
# =============================================================

class CyberSentryEnvironment:
    """Thin page: header and sidebar like the other pages; the content and its polling
    live in environment_tab.py, the generator control in backend/environment_service.py."""
    BG = "#011425"
    DARK_BLUE = "#164979"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    TEXT = "#D6DCE2"

    def __init__(self, parent, app):
        self.app = app
        self.root = create_scrollable_page(parent, self.BG)
        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-16)
        self.title_font = font.Font(family="Roboto Condensed", size=-22, weight="bold")

        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)
        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)
        logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
        if logo_path.exists():
            logo_image = Image.open(logo_path)
            scale = min(600 / logo_image.width, 200 / logo_image.height)
            new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS))
            tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0).place(x=10, y=(86 - new_h) // 2)
        self.network_status = tk.StringVar(value=header_text(self.app.selected_interface, self.app.control_state))
        tk.Label(header, textvariable=self.network_status, bg=self.HEADER_BG, fg=self.TEXT,
                 font=self.text_font).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

        self.sidebar, self.sidebar_buttons = build_sidebar(self.root, self.app, "Detection Environment",
                                                           self.text_font)
        titled_row(self.root, "Detection Environment", help_for("detection environment"), self.BG, self.TEXT,
                   self.title_font).place(x=312, y=110, height=40)
        panel = build_environment_panel(
            self.root, self.app, self.app.environment,
            colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT, "MUTED": "#AFC3D6"},
            fonts={"title": self.title_font, "text": self.text_font, "small": self.small_text_font})
        panel.place(x=312, y=160, width=1075, height=820)
        make_responsive(self.root)

    def on_show(self):
        self.network_status.set(header_text(self.app.selected_interface, self.app.control_state))


# =============================================================
# ABOUT PAGE
# =============================================================

class CyberSentryAbout:
    """Thin page: header and sidebar like the other pages; the text is in about_page.py."""
    BG = "#011425"
    DARK_BLUE = "#164979"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    TEXT = "#D6DCE2"

    def __init__(self, parent, app):
        self.app = app
        self.root = create_scrollable_page(parent, self.BG, design_height=ABOUT_DESIGN_HEIGHT)
        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.body_font = font.Font(family="Roboto Condensed", size=-17)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-15)
        self.title_font = font.Font(family="Roboto Condensed", size=-26, weight="bold")
        self.heading_font = font.Font(family="Roboto Condensed", size=-19, weight="bold")

        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)
        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)
        logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
        if logo_path.exists():
            logo_image = Image.open(logo_path)
            scale = min(600 / logo_image.width, 200 / logo_image.height)
            new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS))
            tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0).place(x=10, y=(86 - new_h) // 2)
        self.network_status = tk.StringVar(value=header_text(self.app.selected_interface, self.app.control_state))
        tk.Label(header, textvariable=self.network_status, bg=self.HEADER_BG, fg=self.TEXT,
                 font=self.text_font).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

        self.sidebar, self.sidebar_buttons = build_sidebar(self.root, self.app, "About", self.text_font)
        panel = build_about_panel(
            self.root,
            colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT, "MUTED": "#AFC3D6",
                    "ACCENT": "#7FC4F0"},
            fonts={"title": self.title_font, "heading": self.heading_font, "text": self.body_font,
                   "small": self.small_text_font},
            wrap=1010)
        panel.place(x=312, y=110, width=1075, height=ABOUT_DESIGN_HEIGHT - 140)
        make_responsive(self.root, design_height=ABOUT_DESIGN_HEIGHT)
        bind_mousewheel(panel, self.root.scroll_canvas)

    def on_show(self):
        self.network_status.set(header_text(self.app.selected_interface, self.app.control_state))


class CyberSentryAccounts(CyberSentryAbout):
    """Accounts page (panel recommendation 1): same header and sidebar; the body is in account_page.py."""

    def __init__(self, parent, app):
        self.app = app
        self.root = create_scrollable_page(parent, self.BG, design_height=ACCOUNTS_DESIGN_HEIGHT)
        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.body_font = font.Font(family="Roboto Condensed", size=-17)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-15)
        self.title_font = font.Font(family="Roboto Condensed", size=-26, weight="bold")

        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)
        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)
        logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
        if logo_path.exists():
            logo_image = Image.open(logo_path)
            scale = min(600 / logo_image.width, 200 / logo_image.height)
            new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS))
            tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0).place(x=10, y=(86 - new_h) // 2)
        self.network_status = tk.StringVar(value=header_text(self.app.selected_interface, self.app.control_state))
        tk.Label(header, textvariable=self.network_status, bg=self.HEADER_BG, fg=self.TEXT,
                 font=self.text_font).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

        self.sidebar, self.sidebar_buttons = build_sidebar(self.root, self.app, "Accounts", self.text_font)
        self.panel = build_account_panel(
            self.root, self.app,
            colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT, "MUTED": "#AFC3D6"},
            fonts={"title": self.title_font, "text": self.body_font, "small": self.small_text_font},
            on_sign_out=self.app.sign_out)
        self.panel.place(x=312, y=110, width=1075, height=760)
        make_responsive(self.root, design_height=ACCOUNTS_DESIGN_HEIGHT)

    def on_show(self):
        super().on_show()
        self.panel.refresh()


# =============================================================
# MAIN CYBERSENTRY APPLICATION CONTROLLER
# =============================================================

class CyberSentryApp:
    # (width, height, min_width, min_height, background) per window mode
    WINDOW_MODES = {
        "login": (980, 720, 850, 600, "#f1f1f3"),
        "app": (1440, 1024, 1100, 720, "#011425"),
    }

    def __init__(self, start_page="login", current_user=None):
        self.root = tk.Tk()
        self.root.title("CyberSentry")
        self.root.resizable(True, True)
        self.current_page = None
        self.window_mode = None
        # Must be a real capture interface name (e.g. "Wi-Fi"), not a label.
        self.selected_interface = list_capture_interfaces()[0]
        # Monitoring starts switched off; the user clicks On (header used to say "Active" while OFFLINE).
        self.control_state = "Off"
        # Signed-in account (public view from account_store: username, role, ...; never the hash)
        self.current_user = current_user       # set by login.py when it opened this app
        self.user_labels = []

        self.pages = {
            "login": CyberSentryLogin,
            "dashboard": CyberSentryDashboard,
            "reports": CyberSentryReports,
            "visualization": CyberSentryVisualization,
            "detection environment": CyberSentryEnvironment,
            "accounts": CyberSentryAccounts,
            "about": CyberSentryAbout,
        }
        # Optional heavy network environment: disabled at start-up; stopped when the app exits.
        self.environment = HeavyEnvironmentService()
        # Main pages are built once and kept, so switching tabs is instant
        # and live monitoring keeps running in the background.
        self.page_instances = {}

        self.show_page(start_page)
        self.root.after(1500, self._refresh_header)

    def _refresh_header(self):
        """Keep the header's network description current (network_info caches the OS query)."""
        page = self.current_page
        status = getattr(page, "network_status", None)
        if status is not None:
            try:
                status.set(header_text(self.selected_interface, self.control_state))
            except tk.TclError:
                pass
        self.root.after(5000, self._refresh_header)

    def refresh_user_labels(self):
        """Sidebar 'Signed in as' line on every built page."""
        alive = []
        for label in self.user_labels:
            try:
                if label.winfo_exists():
                    set_user_label(label, self.current_user)
                    alive.append(label)
            except tk.TclError:
                pass
        self.user_labels[:] = alive

    def sign_out(self):
        """Stop monitoring (if running), forget the signed-in user and return to the login screen."""
        dashboard_page = self.page_instances.get("dashboard")
        if controller.get_state() != "OFF" and dashboard_page is not None:
            try:
                dashboard_page.update_control_status("Off")
            except tk.TclError:
                controller.set_state("OFF")
        self.current_user = None
        self.refresh_user_labels()
        self.show_page("login")

    @staticmethod
    def page_container(page):
        return getattr(page.root, "scroll_viewport", page.root)

    def set_window_mode(self, mode):
        """Resize and center the window only when switching login <-> app."""
        if mode == self.window_mode:
            return
        self.window_mode = mode

        width, height, min_w, min_h, background = self.WINDOW_MODES[mode]
        self.root.state("normal")
        self.root.minsize(
            min(min_w, self.root.winfo_screenwidth() - 80),
            min(min_h, self.root.winfo_screenheight() - 120),
        )
        self.root.configure(bg=background)
        # Centered size is also what "Restore Down" returns to.
        center_window(self.root, width, height)

        if mode == "app":
            # Apply the centered position before maximizing, so it sticks.
            self.root.update_idletasks()
            # Main dashboard opens maximized (fills the screen, taskbar stays visible).
            self.root.state("zoomed")

    def show_page(self, page_name):
        previous = self.current_page
        self.set_window_mode("login" if page_name == "login" else "app")

        page = self.page_instances.get(page_name)
        if page is None:
            page = self.pages[page_name](self.root, self)
            if page_name != "login":
                self.page_instances[page_name] = page
        else:
            container = self.page_container(page)
            container.place(x=0, y=0, relwidth=1, relheight=1)
            container.lift()

        if hasattr(page, "on_show"):
            page.on_show()

        # Hide the old page only after the new one is in place (no flicker).
        if previous is not None and previous is not page:
            old_container = self.page_container(previous)
            if previous in self.page_instances.values():
                old_container.place_forget()
            else:
                old_container.destroy()  # the login page is not reused

        self.current_page = page

    def run(self):
        self.root.mainloop()


# =============================================================
# ENTRY POINT
# =============================================================

if __name__ == "__main__":
    # The random test feed is opt-in (--simulated-feed); its records are
    # labelled SIMULATED and are not model decisions.
    if simulated_feed_enabled():
        threading.Thread(target=run_test_writer, daemon=True).start()
    app = CyberSentryApp()
    app.run()