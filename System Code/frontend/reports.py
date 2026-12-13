import csv
import os
import sys
import tkinter as tk
from tkinter import filedialog, font, ttk, messagebox
from PIL import Image, ImageTk

# Resolve path to backend directory relative to this file
FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.abspath(os.path.join(FRONTEND_DIR, "..", "backend"))

PROJECT_DIR = os.path.dirname(BACKEND_DIR)

for _path in (BACKEND_DIR, PROJECT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

# Real data sources only: the VERIFIED offline evaluation of the labelled
# TON_IoT test split, and the live session store.
from evaluation_results import (  # noqa: E402
    EVALUATION_PATH, confusion_cell_texts, load_test_evaluation, metric_texts,
)
import report_export  # noqa: E402

# Same import order as live_sniffer_ids.py / log_store.py, so this page
# reads the SAME store the live IDS writes to (importing it as plain
# "data_manager" would create a second, empty store).
try:
    from backend.data_manager import data_store  # noqa: E402
except ImportError:
    from data_manager import data_store  # noqa: E402

PREDICTIONS_PATH = os.path.join(os.path.dirname(EVALUATION_PATH), "ton_iot_test_predictions.csv")


class CyberSentryReports:

    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    CELL_BG = "#061827"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"

    def __init__(self, root, app=None):
        self.root = root
        self.app = app
        self.current_page = "Reports"
        self.sidebar_buttons = {}

        self.evaluation, self.evaluation_info = load_test_evaluation()

        if hasattr(self.root, "title"):
            self.root.title("CyberSentry - Evaluation Reports")
            self.root.geometry("1440x1024")
            self.root.minsize(1100, 720)
            self.root.resizable(True, True)
            self.root.configure(bg=self.BG)

        self.header_font = font.Font(family="Arial Narrow", size=-32, weight="bold")
        self.title_font = font.Font(family="Roboto Condensed", size=-18, weight="bold")
        self.value_font = font.Font(family="Roboto Condensed", size=-24, weight="bold")
        self.text_font = font.Font(family="Roboto Condensed", size=-16)

        self.build_ui()

    def build_ui(self):
        self.create_header()
        self.create_sidebar()
        self.create_top_buttons()
        self.create_confusion_matrix()
        self.create_metrics()
        self.create_logs_table()

    def create_header(self):
        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Cybersentry.png")
        if os.path.exists(logo_path):
            try:
                logo_image = Image.open(logo_path)
                scale = min(600 / logo_image.width, 200 / logo_image.height)
                new_w, new_h = int(logo_image.width * scale), int(logo_image.height * scale)
                logo_image = logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
                self.cybersentry_logo = ImageTk.PhotoImage(logo_image)

                tk.Label(
                    header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0
                ).place(x=10, y=(86 - new_h) // 2)
            except Exception as e:
                print(f"[!] Logo load error: {e}")

        iface = getattr(self.app, 'selected_interface', 'Standalone')
        state = getattr(self.app, 'control_state', 'offline report')
        tk.Label(
            header, text=f"{iface} - {state}", bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font
        ).place(x=1240, y=30)

    def create_sidebar(self):
        self.sidebar = tk.Frame(self.root, bg=self.DARK_BLUE)
        self.sidebar.place(x=20, y=110, width=265, height=875)

        self.create_sidebar_button("Dashboard", 22)
        self.create_sidebar_button("Reports", 112)
        self.create_sidebar_button("Visualization", 202)

        if "Reports" in self.sidebar_buttons:
            self.sidebar_buttons["Reports"].configure(bg=self.ACTIVE_BLUE, fg=self.ACTIVE_TEXT)

    def create_sidebar_button(self, name, y):
        button = tk.Label(
            self.sidebar, text=name, font=self.title_font, bg=self.DARK_BLUE, fg=self.TEXT,
            anchor="w", padx=30, cursor="hand2"
        )
        button.place(x=22, y=y, width=225, height=75)
        self.sidebar_buttons[name] = button

        button.bind("<Button-1>", lambda event, page=name: self.change_page(page))
        return button

    def change_page(self, page):
        self.current_page = page
        for name, button in self.sidebar_buttons.items():
            button.configure(
                bg=self.ACTIVE_BLUE if name == page else self.DARK_BLUE,
                fg=self.ACTIVE_TEXT if name == page else self.TEXT
            )

        if page == "Dashboard" and self.app and hasattr(self.app, 'show_page'):
            self.app.show_page("dashboard")
        elif page == "Visualization" and self.app and hasattr(self.app, 'show_page'):
            self.app.show_page("visualization")

    def create_top_buttons(self):
        button_data = [
            ("Generate Report", self.generate_report),
            ("Export PDF", self.export_pdf),
            ("Export CSV", self.export_csv),
            ("Report Status", self.report_status)
        ]
        start_x, start_y, button_width, button_height, gap = 312, 110, 260, 72, 15

        for index, (text, command) in enumerate(button_data):
            tk.Button(
                self.root, text=text, font=self.title_font, bg=self.DARK_BLUE, fg=self.TEXT,
                activebackground=self.DARK_BLUE, activeforeground=self.TEXT, bd=0, relief="flat",
                cursor="hand2", command=command
            ).place(x=start_x + index * (button_width + gap), y=start_y, width=button_width, height=button_height)

    def create_confusion_matrix(self):
        tk.Label(
            self.root, text="Confusion Matrix - TON_IoT Test Set", bg=self.BG, fg=self.TEXT, font=self.title_font
        ).place(x=315, y=200)

        panel = tk.Frame(self.root, bg=self.DARK_BLUE)
        panel.place(x=312, y=230, width=1075, height=180)

        tk.Label(panel, text="Predicted: Normal", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=450, y=10)
        tk.Label(panel, text="Predicted: Anomaly", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=780, y=10)
        tk.Label(panel, text="Actual: Normal", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=140, y=55)
        tk.Label(panel, text="Actual: Anomaly", bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(x=140, y=115)

        # Values only from a VERIFIED offline evaluation (evaluate_ton_iot.py);
        # the previously hard-coded numbers could not be traced to the model.
        tn, fp, fn, tp = confusion_cell_texts(self.evaluation)
        matrix_cells = [(350, 40, tn), (680, 40, fp), (350, 100, fn), (680, 100, tp)]

        source = self.evaluation_info["source_line"] if self.evaluation else self.evaluation_info
        tk.Label(panel, text=source.replace("\n", "  "), bg=self.DARK_BLUE,
                 fg=self.TEXT if self.evaluation else "#FFC107", font=self.text_font,
                 anchor="w").place(x=10, y=152, width=1055, height=24)

        for x, y, display_text in matrix_cells:
            cell = tk.Frame(panel, bg=self.CELL_BG)
            cell.place(x=x, y=y, width=320, height=50)

            lbl = tk.Label(cell, text=display_text, bg=self.CELL_BG, fg=self.TEXT, font=self.value_font)
            lbl.place(relx=0.5, rely=0.5, anchor="center")

    def create_metrics(self):
        # Metric cards computed from labelled test data (n/a without it).
        m = metric_texts(self.evaluation)
        metrics_data = [
            ("Accuracy", m["Accuracy"], 312, 430),
            ("Precision", m["Precision"], 675, 430),
            ("Recall (Detection Rate)", m["Recall"], 1037, 430),
            ("F1-Score", m["F1-Score"], 312, 600),
            ("ROC-AUC", m["ROC-AUC"], 675, 600),
            ("FPR / FNR", m["FPR/FNR"], 1037, 600)
        ]

        for title, val, x, y in metrics_data:
            card = tk.Frame(self.root, bg=self.DARK_BLUE)
            card.place(x=x, y=y, width=350, height=155)

            tk.Label(card, text=title, bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).pack(side="top", pady=15)
            
            # Adjusted font size slightly for multi-metric text fitting
            font_to_use = font.Font(family="Roboto Condensed", size=-18, weight="bold") if "FPR" in val else self.value_font
            val_lbl = tk.Label(card, text=val, bg=self.DARK_BLUE, fg=self.TEXT, font=font_to_use)
            val_lbl.pack(side="top", pady=5)

    def create_logs_table(self):
        tk.Label(
            self.root, text="Test Set Sample Logs - TON_IoT Evaluation Data", bg=self.BG, fg=self.TEXT, font=self.title_font
        ).place(x=315, y=775)

        table_container = tk.Frame(self.root, bg=self.CELL_BG)
        table_container.place(x=312, y=810, width=1075, height=175)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=self.CELL_BG, foreground=self.TEXT, fieldbackground=self.CELL_BG, rowheight=28)
        style.configure("Treeview.Heading", background=self.DARK_BLUE, foreground=self.TEXT, font=("Roboto Condensed", 11, "bold"))
        style.map("Treeview", background=[("selected", self.ACTIVE_BLUE)])

        cols = ("Test row", "Ground truth (type)", "Model decision / anomaly score")
        self.log_table = ttk.Treeview(table_container, columns=cols, show="headings")

        for col in cols:
            self.log_table.heading(col, text=col)
            self.log_table.column(col, anchor="center", width=340)

        scrollbar = ttk.Scrollbar(table_container, orient="vertical", command=self.log_table.yview)
        self.log_table.configure(yscroll=scrollbar.set)
        self.log_table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.fill_logs_table()

    def fill_logs_table(self, limit=200):
        """Rows from the real test-split predictions file, or a notice."""
        self.log_table.delete(*self.log_table.get_children())
        if not (self.evaluation and os.path.exists(PREDICTIONS_PATH)):
            self.log_table.insert("", "end", values=("-", "No verified offline evaluation", "-"))
            return
        with open(PREDICTIONS_PATH, newline="", encoding="utf-8") as f:
            for i, row in enumerate(csv.DictReader(f)):
                if i >= limit:
                    break
                truth = "ANOMALY" if row["label"] == "1" else "NORMAL"
                decision = "ANOMALY" if row["prediction"] == "1" else "NORMAL"
                self.log_table.insert("", "end", values=(
                    f"#{row['row_index']}", f"{truth} ({row['type']})",
                    f"{decision} / {float(row['anomaly_score']):.4f}"))

    def generate_report(self):
        """Reload the evaluation file and redraw the page with it."""
        self.evaluation, self.evaluation_info = load_test_evaluation()
        for widget in list(self.root.winfo_children()):
            widget.destroy()
        self.build_ui()
        messagebox.showinfo("Report", self.evaluation_info["source_line"] if self.evaluation
                            else self.evaluation_info, parent=self.root)

    def _export(self, extension, writer):
        path = filedialog.asksaveasfilename(
            parent=self.root, defaultextension=f".{extension}",
            initialfile=os.path.basename(report_export.default_report_path(extension)),
            filetypes=[(extension.upper(), f"*.{extension}")])
        if not path:
            return
        try:
            writer(path, data_store, interface=getattr(self.app, "selected_interface", ""),
                   generated_by="reports.py")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)
            return
        messagebox.showinfo("Export complete", f"Saved {path}", parent=self.root)

    def export_pdf(self):
        self._export("pdf", report_export.export_pdf)

    def export_csv(self):
        self._export("csv", report_export.export_csv)

    def report_status(self):
        if self.evaluation:
            text = (f"{self.evaluation_info['source_line']}\nDataset: {self.evaluation_info['dataset']} "
                    f"(sha256 {self.evaluation_info['dataset_sha256']}...)\n"
                    f"Model threshold: {self.evaluation_info['threshold']}")
        else:
            text = self.evaluation_info
        messagebox.showinfo("Report Status", text, parent=self.root)


if __name__ == "__main__":
    root = tk.Tk()
    app = CyberSentryReports(root)
    root.mainloop()