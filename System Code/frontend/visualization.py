import os
import sys
import tkinter as tk
from tkinter import font, filedialog, messagebox
from PIL import Image, ImageTk

from responsive_layout import make_responsive

# Resolve backend path
FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.abspath(os.path.join(FRONTEND_DIR, "..", "backend"))

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)


class CyberSentryVisualization:

    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"
    ACCENT = "#DFFF00"
    PANEL_BG = "#061827"

    def __init__(self, root, app=None):
        self.root = root
        self.app = app

        self.root.title("CyberSentry - Visualization")
        self.root.geometry("1440x1024")
        self.root.minsize(1100, 720)
        self.root.resizable(True, True)
        self.root.configure(bg=self.BG)

        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-16)

        self.current_page = "Visualization"
        self.chart_canvases = {}

        self.build_ui()
        # High-frequency polling loop for real-time visualization updates (300ms)
        self.root.after(300, self.refresh_charts)

    def build_ui(self):
        self.create_header()
        self.create_sidebar()
        self.create_top_buttons()
        self.create_visualization_panels()
        make_responsive(self.root)

    def create_header(self):
        header = tk.Frame(self.root, bg=self.HEADER_BG)
        self.header = header
        header.place(x=0, y=0, width=1440, height=88)

        self.header_border = tk.Frame(self.root, bg=self.BORDER_BLUE)
        self.header_border.place(x=0, y=86, width=1440, height=2)

        logo_path = os.path.join(FRONTEND_DIR, "Cybersentry.png")

        try:
            logo_image = Image.open(logo_path)
            max_width, max_height = 600, 200
            original_width, original_height = logo_image.size
            scale = min(max_width / original_width, max_height / original_height)
            new_width, new_height = int(original_width * scale), int(original_height * scale)

            logo_image = logo_image.resize((new_width, new_height), Image.Resampling.LANCZOS)
            self.cybersentry_logo = ImageTk.PhotoImage(logo_image)

            logo_label = tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0, highlightthickness=0)
            logo_label.place(x=10, y=(86 - new_height) // 2)
        except Exception:
            pass

        interface_str = getattr(self.app, 'selected_interface', 'eth0')
        state_str = getattr(self.app, 'control_state', 'Active')

        tk.Label(
            header,
            text=f"{interface_str} - {state_str}",
            bg=self.HEADER_BG,
            fg=self.TEXT,
            font=self.text_font
        ).place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

    def create_sidebar(self):
        self.sidebar = tk.Frame(self.root, bg=self.DARK_BLUE)
        self.sidebar.place(x=12, y=110, width=265, height=875)

        self.dashboard_button = self.create_sidebar_button(text="Dashboard", y=10, command=self.dashboard_clicked)
        self.reports_button = self.create_sidebar_button(text="Reports", y=100, command=self.reports_clicked)

        self.visualization_button = tk.Button(
            self.sidebar, text="Visualization", font=self.text_font, bg=self.ACTIVE_BLUE, fg=self.ACTIVE_TEXT,
            activebackground=self.ACTIVE_BLUE, activeforeground=self.ACTIVE_TEXT, bd=0, relief="flat", anchor="w", padx=30, cursor="hand2", command=self.visualization_clicked
        )
        self.visualization_button.place(x=15, y=190, width=225, height=75)

    def create_sidebar_button(self, text, y, command):
        button = tk.Button(self.sidebar, text=text, font=self.text_font, bg=self.DARK_BLUE, fg=self.TEXT, activebackground=self.DARK_BLUE, activeforeground=self.TEXT, bd=0, relief="flat", anchor="w", padx=30, cursor="hand2", command=command)
        button.place(x=15, y=y, width=225, height=75)
        return button

    def create_top_buttons(self):
        self.legend_button = tk.Button(self.root, text="Severity Legend", font=self.text_font, bg=self.DARK_BLUE, fg=self.TEXT, activebackground=self.DARK_BLUE, activeforeground=self.TEXT, bd=0, relief="flat", cursor="hand2", command=self.open_severity_legend)
        self.legend_button.place(x=312, y=110, width=500, height=80)

    def create_visualization_panels(self):
        self.chart_canvases["dr_score"] = self.create_chart_panel(title="Live DR-Score Stream", x=312, y=225, width=500, height=300, draw_func=self.draw_dr_score_graph)
        self.chart_canvases["timeline"] = self.create_chart_panel(title="Live Traffic Timeline", x=830, y=225, width=500, height=300, draw_func=self.draw_timeline_chart)
        self.chart_canvases["severity"] = self.create_chart_panel(title="Live Threat Severity Distribution", x=312, y=570, width=500, height=300, draw_func=self.draw_severity_chart)
        self.chart_canvases["traffic"] = self.create_chart_panel(title="Live Protocol Distribution", x=830, y=570, width=500, height=300, draw_func=self.draw_traffic_instance_chart)

    def create_chart_panel(self, title, x, y, width, height, draw_func):
        tk.Label(self.root, text=title, bg=self.BG, fg=self.TEXT, font=self.small_text_font).place(x=x, y=y - 22)

        panel = tk.Frame(self.root, bg=self.DARK_BLUE)
        panel.place(x=x, y=y, width=width, height=height)

        tk.Frame(panel, bg=self.ACCENT).place(x=0, y=0, width=5, height=height)

        canvas = tk.Canvas(panel, bg=self.PANEL_BG, highlightthickness=0)
        canvas.place(x=15, y=15, width=width - 30, height=height - 30)

        canvas.bind("<Configure>", lambda event, c=canvas, df=draw_func: df(c))
        return canvas

    # =========================================================
    # LIVE REAL-TIME VISUALIZATION LOGIC
    # =========================================================

    def refresh_charts(self):
        if self.current_page == "Visualization":
            for name, canvas in self.chart_canvases.items():
                if canvas.winfo_exists():
                    canvas.event_generate("<Configure>")
            self.root.after(300, self.refresh_charts)

    def _get_dashboard_instance(self):
        return getattr(self.app, 'pages', {}).get('dashboard') if self.app else None

    def draw_dr_score_graph(self, canvas):
        canvas.delete("all")
        w, h = canvas.winfo_width(), canvas.winfo_height()
        if w <= 10 or h <= 10:
            return

        for y in range(20, h - 20, 40):
            canvas.create_line(30, y, w - 10, y, fill="#1E3A5F", dash=(2, 4))

        scores = getattr(self.app, 'dr_score_history', []) if self.app else []

        if not scores:
            canvas.create_text(w // 2, h // 2, text="Awaiting Live Packet Stream...", fill=self.TEXT, font=("Roboto Condensed", 11))
            return

        step = (w - 50) / max(len(scores) - 1, 1)
        points = []

        for i, val in enumerate(scores):
            x = 30 + (i * step)
            y = (h - 30) - (val * (h - 50))
            points.append((x, y))

        for i in range(len(points) - 1):
            p1, p2 = points[i], points[i + 1]
            color = "#FF4D4D" if scores[i + 1] > 0.5 else "#00FFCC"
            canvas.create_line(p1[0], p1[1], p2[0], p2[1], fill=color, width=2)
            canvas.create_oval(p2[0] - 3, p2[1] - 3, p2[0] + 3, p2[1] + 3, fill=color, outline="")

        canvas.create_text(15, 10, text="1.0", fill=self.TEXT, font=("Roboto Condensed", 8))
        canvas.create_text(15, h - 30, text="0.0", fill=self.TEXT, font=("Roboto Condensed", 8))

    def draw_timeline_chart(self, canvas):
        canvas.delete("all")
        w, h = canvas.winfo_width(), canvas.winfo_height()
        if w <= 10 or h <= 10:
            return

        dashboard = self._get_dashboard_instance()
        counts = getattr(dashboard, 'packet_counts', [0] * 10) if dashboard else []
        
        if not counts or sum(counts) == 0:
            canvas.create_text(w // 2, h // 2, text="No Packet Traffic Captured", fill=self.TEXT, font=("Roboto Condensed", 11))
            return

        bar_w = (w - 40) / len(counts)
        max_c = max(max(counts), 1)

        for i, count in enumerate(counts):
            x0 = 30 + (i * bar_w) + 4
            x1 = x0 + bar_w - 8
            bar_h = (count / max_c) * (h - 60)
            y0 = (h - 30) - bar_h
            y1 = h - 30

            color = "#FF4D4D" if count > 8 else "#2385C6"
            canvas.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
            canvas.create_text((x0 + x1) / 2, y0 - 8, text=str(count), fill=self.TEXT, font=("Roboto Condensed", 8))
            canvas.create_text((x0 + x1) / 2, h - 15, text=f"-{len(counts)-i}s", fill=self.TEXT, font=("Roboto Condensed", 8))

    def draw_severity_chart(self, canvas):
        canvas.delete("all")
        w, h = canvas.winfo_width(), canvas.winfo_height()
        if w <= 10 or h <= 10:
            return

        dashboard = self._get_dashboard_instance()
        history = getattr(dashboard, 'dr_score_history', []) if dashboard else []

        low = sum(1 for s in history if s < 0.25)
        med = sum(1 for s in history if 0.25 <= s < 0.50)
        high = sum(1 for s in history if 0.50 <= s < 0.75)
        crit = sum(1 for s in history if s >= 0.75)

        total = len(history)
        if total == 0:
            canvas.create_text(w // 2, h // 2, text="Awaiting Live Metrics...", fill=self.TEXT, font=("Roboto Condensed", 11))
            return

        slices = [
            ("Low (<0.25)", low, "#4CAF50"),
            ("Medium (<0.50)", med, "#FFC107"),
            ("High (<0.75)", high, "#FF9800"),
            ("Critical (>=0.75)", crit, "#F44336")
        ]

        cx, cy = w // 3, h // 2
        r = min(w, h) // 3

        start_ang = 0
        for name, val, color in slices:
            if val == 0:
                continue
            extent = (val / total) * 360
            canvas.create_arc(cx - r, cy - r, cx + r, cy + r, start=start_ang, extent=extent, fill=color, outline=self.PANEL_BG)
            start_ang += extent

        canvas.create_oval(cx - r // 2, cy - r // 2, cx + r // 2, cy + r // 2, fill=self.PANEL_BG, outline="")

        lx = (w * 2) // 3 - 20
        for i, (name, val, color) in enumerate(slices):
            ly = (h // 5) + (i * 24)
            pct = int((val / total) * 100)
            canvas.create_rectangle(lx, ly, lx + 12, ly + 12, fill=color, outline="")
            canvas.create_text(lx + 20, ly + 6, text=f"{name}: {pct}%", fill=self.TEXT, anchor="w", font=("Roboto Condensed", 9))

    def draw_traffic_instance_chart(self, canvas):
        canvas.delete("all")
        w, h = canvas.winfo_width(), canvas.winfo_height()
        if w <= 10 or h <= 10:
            return

        dashboard = self._get_dashboard_instance()
        packets = getattr(dashboard, 'captured_packets', []) if dashboard else []

        proto_counts = {"TCP": 0, "UDP": 0, "IP": 0, "OTHER": 0}
        for pkt in packets:
            proto = pkt[3] if len(pkt) > 3 else "OTHER"
            if proto in proto_counts:
                proto_counts[proto] += 1
            else:
                proto_counts["OTHER"] += 1

        protocols = list(proto_counts.keys())
        volumes = list(proto_counts.values())
        max_v = max(max(volumes), 1)

        bar_h = (h - 40) / len(protocols)

        for i, proto in enumerate(protocols):
            y0 = 20 + (i * bar_h) + 4
            y1 = y0 + bar_h - 8
            x0 = 50
            x1 = x0 + ((volumes[i] / max_v) * (w - 110))

            canvas.create_text(25, (y0 + y1) / 2, text=proto, fill=self.TEXT, font=("Roboto Condensed", 9))
            canvas.create_rectangle(x0, y0, max(x1, x0 + 2), y1, fill="#00FFCC", outline="")
            canvas.create_text(x1 + 18, (y0 + y1) / 2, text=str(volumes[i]), fill=self.TEXT, font=("Roboto Condensed", 8))

    def open_severity_legend(self):
        popup = tk.Toplevel(self.root)
        popup.title("Severity Legend")
        popup.geometry("420x360")
        popup.resizable(False, False)
        popup.configure(bg=self.BG)

        tk.Label(popup, text="Severity Legend", bg=self.BG, fg=self.TEXT, font=self.text_font).place(x=25, y=25)

        legend_items = [
            ("Low Severity (< 0.25 DR-Score)", "#4CAF50"), 
            ("Medium Severity (0.25 - 0.49 DR-Score)", "#FFC107"), 
            ("High Severity (0.50 - 0.74 DR-Score)", "#FF9800"), 
            ("Critical Severity (>= 0.75 DR-Score)", "#F44336")
        ]
        for index, (name, color) in enumerate(legend_items):
            y = 95 + (index * 55)
            tk.Frame(popup, bg=color).place(x=30, y=y, width=28, height=28)
            tk.Label(popup, text=name, bg=self.BG, fg=self.TEXT, font=self.small_text_font).place(x=75, y=y + 2)

    def dashboard_clicked(self):
        if self.app and hasattr(self.app, 'show_page'):
            self.app.show_page("dashboard")

    def reports_clicked(self):
        if self.app and hasattr(self.app, 'show_page'):
            self.app.show_page("reports")

    def visualization_clicked(self):
        if self.app and hasattr(self.app, 'show_page'):
            self.app.show_page("visualization")


if __name__ == "__main__":
    root = tk.Tk()
    app = CyberSentryVisualization(root)
    root.mainloop()