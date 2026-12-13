"""
replay_demo.py
--------------
"TON_IoT Replay" demonstration window (decision D1).

Shows recorded, labelled TON_IoT TEST records going through the real
MAD-GAN pipeline (backend/replay_source.py). The ground-truth label and
the model's prediction are always shown in separate columns; the running
confusion matrix and metrics are computed from those two columns only.

Opened from:
  * dashboard.py          Reports page -> "TON_IoT Replay Demo"
  * CyberSentry_single.py Reports page -> "TON_IoT Replay Demo"
  * standalone:           .\\run_cybersentry.ps1 demo ["<csv>"]
"""
import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(FRONTEND_DIR)
BACKEND_DIR = os.path.join(PROJECT_ROOT, "backend")
for _p in (PROJECT_ROOT, BACKEND_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import replay_source  # noqa: E402
import report_export  # noqa: E402

try:
    from backend.data_manager import data_store  # same store as the live IDS
except ImportError:
    from data_manager import data_store

BG = "#011425"
PANEL = "#164979"
CELL = "#061827"
TEXT = "#D6DCE2"
GOOD = "#55FF55"
BAD = "#FF5555"
WARN = "#FFC107"
BANNER_BG = "#B36B00"
# Requested pace. "max" = as fast as the model answers (each record is a real
# generator + discriminator call, roughly 5 records/s on this laptop).
SPEEDS = ("1", "2", "4", "max")


def _rate(value):
    return 0.0 if value == "max" else float(value)


def _pct(v):
    return "n/a" if v is None or v != v else f"{v * 100:.2f}%"


class ReplayDemoWindow:
    def __init__(self, master=None, csv_path=None, pipeline_provider=None, live_running=None, standalone=False):
        """
        master            Tk parent (None -> own Tk root, standalone mode)
        pipeline_provider callable returning an already-loaded
                          CyberSentryInferencePipeline, or None to load one
        live_running      callable -> True while live capture is running
                          (replay refuses to start then, so the two never mix)
        """
        self.standalone = standalone or master is None
        self.win = tk.Tk() if master is None else tk.Toplevel(master)
        self.win.title("CyberSentry - TON_IoT Replay (demonstration mode)")
        self.win.configure(bg=BG)
        sw, sh = self.win.winfo_screenwidth(), self.win.winfo_screenheight()
        width, height = min(1320, sw - 40), min(880, sh - 90)
        self.win.geometry(f"{width}x{height}+{max((sw - width) // 2, 0)}+{max((sh - height) // 2 - 20, 0)}")
        self.win.minsize(min(1100, sw - 40), min(680, sh - 90))
        self.win.lift()
        self.win.focus_force()
        self.csv_path = csv_path or replay_source.DEFAULT_CSV
        self.pipeline_provider = pipeline_provider
        self.live_running = live_running or (lambda: False)
        self.pipeline = None
        self.runner = None
        self.meta = None
        self.records = None
        self.shown = 0
        self.speed = tk.StringVar(value=str(int(replay_source.DEFAULT_RATE)))
        self._build()
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        self._poll()

    # ------------------------------------------------------------------ UI
    def _build(self):
        w = self.win
        tk.Label(w, text="TON_IoT REPLAY  -  DEMONSTRATION MODE  -  recorded, labelled test records (not live traffic)",
                 bg=BANNER_BG, fg="white", font=("Arial", 13, "bold")).pack(fill="x")
        self.info = tk.Label(w, text="Source: TON_IoT Replay  |  dataset not loaded yet", bg=BG, fg=TEXT,
                             font=("Consolas", 10), anchor="w", justify="left")
        self.info.pack(fill="x", padx=12, pady=(6, 2))

        bar = tk.Frame(w, bg=BG)
        bar.pack(fill="x", padx=12, pady=4)
        self.btn_start = self._button(bar, "Load && Start", self.start)
        self.btn_pause = self._button(bar, "Pause", self.toggle_pause, state="disabled")
        self.btn_stop = self._button(bar, "Stop", self.stop, state="disabled")
        tk.Label(bar, text="  Records / second:", bg=BG, fg=TEXT, font=("Arial", 11)).pack(side="left")
        speed = tk.OptionMenu(bar, self.speed, *SPEEDS, command=self._set_speed)
        speed.configure(bg=PANEL, fg=TEXT, highlightthickness=0, bd=0)
        speed.pack(side="left", padx=4)
        self._button(bar, "Export PDF", self.export_pdf)
        self._button(bar, "Export CSV", self.export_csv)

        self.status = tk.Label(w, text="Idle. Click 'Load & Start'.", bg=BG, fg=WARN, font=("Arial", 15, "bold"), anchor="w")
        self.status.pack(fill="x", padx=12, pady=(4, 2))
        self.progress = ttk.Progressbar(w, mode="determinate")
        self.progress.pack(fill="x", padx=12, pady=(0, 6))

        body = tk.Frame(w, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=4)
        # uniform group: the 3:2 split holds even when the table asks for more width
        body.grid_columnconfigure(0, weight=3, uniform="replay")
        body.grid_columnconfigure(1, weight=2, uniform="replay")
        body.grid_rowconfigure(0, weight=1)

        left = tk.Frame(body, bg=PANEL)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        tk.Label(left, text="Replayed records (newest first) - ground truth and model prediction are separate columns",
                 bg=PANEL, fg=TEXT, font=("Arial", 11, "bold"), anchor="w").pack(fill="x", padx=6, pady=4)
        style = ttk.Style(w)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Replay.Treeview", background=CELL, fieldbackground=CELL, foreground=TEXT, rowheight=22)
        style.configure("Replay.Treeview.Heading", background=PANEL, foreground=TEXT)
        cols = ("seq", "row", "segment", "truth", "pred", "score", "thr", "mse", "dr", "result")
        heads = ("#", "CSV row", "Segment", "Ground truth", "Model", "Score",
                 "Threshold", "MSE", "DR", "Result")
        widths = (36, 60, 90, 130, 75, 62, 66, 58, 46, 90)
        tv = ttk.Treeview(left, columns=cols, show="headings", style="Replay.Treeview")
        for c, h, wd in zip(cols, heads, widths):
            tv.heading(c, text=h)
            tv.column(c, width=wd, minwidth=30, anchor="center", stretch=True)
        tv.tag_configure("ok", foreground=GOOD)
        tv.tag_configure("fp", foreground=WARN)
        tv.tag_configure("fn", foreground=BAD)
        sb = ttk.Scrollbar(left, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tv.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.table = tv

        right = tk.Frame(body, bg=BG)
        right.grid(row=0, column=1, sticky="nsew")

        cmf = tk.Frame(right, bg=PANEL)
        cmf.pack(fill="x", pady=(0, 8))
        tk.Label(cmf, text="Replay confusion matrix (model vs dataset label)", bg=PANEL, fg=TEXT,
                 font=("Arial", 11, "bold")).grid(row=0, column=0, columnspan=3, sticky="w", padx=6, pady=4)
        tk.Label(cmf, text="", bg=PANEL).grid(row=1, column=0)
        tk.Label(cmf, text="Predicted NORMAL", bg=PANEL, fg=TEXT).grid(row=1, column=1, padx=4)
        tk.Label(cmf, text="Predicted ANOMALY", bg=PANEL, fg=TEXT).grid(row=1, column=2, padx=4)
        tk.Label(cmf, text="Actual NORMAL", bg=PANEL, fg=TEXT).grid(row=2, column=0, padx=6, sticky="e")
        tk.Label(cmf, text="Actual ATTACK", bg=PANEL, fg=TEXT).grid(row=3, column=0, padx=6, sticky="e")
        self.cells = {}
        for key, r, c, color in (("tn", 2, 1, GOOD), ("fp", 2, 2, WARN), ("fn", 3, 1, BAD), ("tp", 3, 2, GOOD)):
            lab = tk.Label(cmf, text=f"{key.upper()} 0", bg=CELL, fg=color, font=("Arial", 15, "bold"), width=9, pady=6)
            lab.grid(row=r, column=c, padx=4, pady=4)
            self.cells[key] = lab

        mf = tk.Frame(right, bg=PANEL)
        mf.pack(fill="x", pady=(0, 8))
        tk.Label(mf, text="Replay metrics (computed from the rows on the left)", bg=PANEL, fg=TEXT,
                 font=("Arial", 11, "bold")).pack(anchor="w", padx=6, pady=4)
        self.metric_label = tk.Label(mf, text="-", bg=PANEL, fg=TEXT, font=("Consolas", 12), justify="left", anchor="w")
        self.metric_label.pack(fill="x", padx=8, pady=(0, 6))

        pf = tk.Frame(right, bg=PANEL)
        pf.pack(fill="both", expand=True)
        tk.Label(pf, text="Detection by TON_IoT type (replay)", bg=PANEL, fg=TEXT,
                 font=("Arial", 11, "bold")).pack(anchor="w", padx=6, pady=4)
        ptv = ttk.Treeview(pf, columns=("type", "n", "flag", "rate"), show="headings", height=11, style="Replay.Treeview")
        for c, h, wd in (("type", "Type", 110), ("n", "Replayed", 70), ("flag", "Flagged anomaly", 110), ("rate", "Rate", 70)):
            ptv.heading(c, text=h)
            ptv.column(c, width=wd, anchor="center")
        ptv.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.per_type = ptv

        self.detail = tk.Label(w, text="", bg=CELL, fg=TEXT, font=("Consolas", 11), anchor="w", justify="left")
        self.detail.pack(fill="x", padx=12, pady=(4, 10), ipady=6)

    def _button(self, parent, text, cmd, state="normal"):
        b = tk.Button(parent, text=text.replace("&&", "&"), command=cmd, bg=PANEL, fg=TEXT, activebackground="#2385C6",
                      bd=0, padx=12, pady=4, font=("Arial", 11), state=state, cursor="hand2")
        b.pack(side="left", padx=4)
        return b

    # ------------------------------------------------------------ actions
    def start(self):
        if self.runner is not None and self.runner.is_alive():
            return
        if self.live_running():
            messagebox.showwarning("Live capture is running",
                                   "Stop live monitoring first (click Off). Replay and live capture are kept "
                                   "apart so replayed records are never mixed with live decisions.", parent=self.win)
            return
        if not os.path.exists(self.csv_path):
            path = filedialog.askopenfilename(parent=self.win, title="Select train_test_network(in).csv",
                                              filetypes=[("CSV", "*.csv")])
            if not path:
                return
            self.csv_path = path
        self.btn_start.configure(state="disabled")
        self.status.configure(text="Loading model and verifying the dataset split (this takes a few seconds)...", fg=WARN)
        threading.Thread(target=self._prepare_and_run, daemon=True).start()

    def _prepare_and_run(self):
        try:
            if self.pipeline is None:
                pipe = self.pipeline_provider() if self.pipeline_provider else None
                if pipe is None:
                    from inference_pipeline import CyberSentryInferencePipeline
                    pipe = CyberSentryInferencePipeline()
                self.pipeline = pipe
            if self.records is None:
                self.meta, self.records = replay_source.build_scenario(
                    self.csv_path, scaler=self.pipeline.scaler, feature_names=self.pipeline.feature_names)
                replay_source.save_scenario(self.meta, self.records)
        except Exception as exc:
            msg = str(exc)
            self.win.after(0, lambda: self._fail(msg))
            return
        self.win.after(0, self._launch)

    def _fail(self, msg):
        self.btn_start.configure(state="normal")
        self.status.configure(text="Replay could not start - see message", fg=BAD)
        messagebox.showerror("Replay refused", msg, parent=self.win)

    def _launch(self):
        self.table.delete(*self.table.get_children())
        self.shown = 0
        self.runner = replay_source.ReplayRunner(self.pipeline, self.meta, self.records,
                                                 data_store=data_store, rate=_rate(self.speed.get()))
        s = self.runner.session
        cut = f"{s.mse_cutoff:.4f}" if s.mse_cutoff else "n/a"
        self.info.configure(text=(
            f"Source: {replay_source.SOURCE_NAME}  |  {os.path.basename(self.meta['dataset_path'])}  "
            f"sha256 {self.meta['dataset_sha256'][:16]}...  |  split VERIFIED (test rows only)  |  seed {self.meta['seed']}\n"
            f"Decision: ANOMALY if anomaly score > {s.threshold:.6f} (trained threshold, no live gate)  |  "
            f"equivalent reconstruction-MSE cut-off {cut}"))
        self.progress.configure(maximum=s.total, value=0)
        self.btn_pause.configure(state="normal", text="Pause")
        self.btn_stop.configure(state="normal")
        import time as _time
        self._t0 = _time.monotonic()
        self.runner.start()

    def toggle_pause(self):
        if not self.runner:
            return
        self.runner.pause(not self.runner.paused)
        self.btn_pause.configure(text="Resume" if self.runner.paused else "Pause")

    def stop(self):
        if self.runner:
            self.runner.stop()

    def _set_speed(self, value):
        if self.runner:
            self.runner.rate = _rate(value)

    def _session(self):
        return self.runner.session if self.runner else None

    def _export(self, ext, writer):
        s = self._session()
        if s is None or not s.snapshot():
            messagebox.showinfo("Nothing to export", "Run the replay first.", parent=self.win)
            return
        path = filedialog.asksaveasfilename(
            parent=self.win, defaultextension=f".{ext}", filetypes=[(ext.upper(), f"*.{ext}")],
            initialfile=os.path.basename(report_export.default_report_path(ext)).replace("Report", "Replay"))
        if not path:
            return
        try:
            writer(path, s)
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.win)
            return
        messagebox.showinfo("Export complete", f"Saved {path}", parent=self.win)

    def export_pdf(self):
        self._export("pdf", report_export.export_replay_pdf)

    def export_csv(self):
        self._export("csv", report_export.export_replay_csv)

    def close(self):
        self.stop()
        try:
            self.win.destroy()
        except tk.TclError:
            pass

    # ------------------------------------------------------------ refresh
    def _poll(self):
        try:
            self._refresh()
        except tk.TclError:
            return
        self.win.after(250, self._poll)

    def _refresh(self):
        s = self._session()
        if s is None:
            return
        recs = s.snapshot()
        for r in recs[self.shown:]:
            tag = "ok" if r.correct else ("fp" if r.outcome == "FP" else "fn")
            self.table.insert("", 0, tags=(tag,), values=(
                r.seq, r.row_index, r.segment, f"{r.ground_truth} ({r.true_type})", r.prediction,
                f"{r.anomaly_score:.4f}", f"{r.threshold:.4f}", f"{r.reconstruction_error:.4f}",
                f"{r.dr_score:.2f}", f"{'correct' if r.correct else 'WRONG'} ({r.outcome})"))
        new = len(recs) > self.shown
        self.shown = len(recs)
        self.progress.configure(value=len(recs))

        if s.error:
            self.status.configure(text=f"Replay stopped by an error: {s.error}", fg=BAD)
        elif s.running:
            seg = recs[-1].segment if recs else ""
            seg_n = len(self.meta["segments"])
            seg_i = (self.records[len(recs) - 1].segment_index + 1) if recs else 1
            kind = "attack" if recs and recs[-1].ground_truth == "ATTACK" else "normal"
            import time as _time
            elapsed = max(_time.monotonic() - getattr(self, "_t0", _time.monotonic()), 1e-6)
            self.status.configure(
                text=f"Now replaying: {seg.upper()} ({kind})  -  segment {seg_i}/{seg_n}  -  record {len(recs)}/{s.total}"
                     f"  -  {len(recs) / elapsed:.1f} rec/s"
                     + ("  [PAUSED]" if self.runner.paused else ""), fg=BAD if kind == "attack" else GOOD)
        elif recs:
            self.status.configure(text=("Replay finished" if s.finished else "Replay stopped") +
                                  f" - {len(recs)}/{s.total} records. Export the report with the buttons above.",
                                  fg=TEXT)
            self.btn_start.configure(state="normal", text="Restart")
            self.btn_pause.configure(state="disabled")
            self.btn_stop.configure(state="disabled")

        if not new:
            return
        m = s.metrics()
        cm = m["confusion_matrix"]
        for k in ("tn", "fp", "fn", "tp"):
            self.cells[k].configure(text=f"{k.upper()} {cm[k]}")
        self.metric_label.configure(text=(
            f"Accuracy   {_pct(m['accuracy'])}\nPrecision  {_pct(m['precision'])}\n"
            f"Recall/DR  {_pct(m['recall'])}\nF1-score   {_pct(m['f1'])}\nFPR        {_pct(m['fpr'])}\n"
            f"n = {m['n']} ({m['n_normal']} normal, {m['n_anomaly']} attack)"))
        self.per_type.delete(*self.per_type.get_children())
        for t, d in sorted(s.per_type().items()):
            self.per_type.insert("", "end", values=(t, d["n"], d["flagged"], f"{d['flagged_rate'] * 100:.1f}%"))
        r = recs[-1]
        cmp_ = ">" if r.anomaly_score > r.threshold else "<="
        cut = f" (cut-off {s.mse_cutoff:.4f})" if s.mse_cutoff else ""
        self.detail.configure(text=(
            f"Latest: CSV row {r.row_index}  |  ground truth: {r.ground_truth} ({r.true_type})  |  "
            f"model: {r.prediction}  |  score {r.anomaly_score:.4f} {cmp_} threshold {r.threshold:.4f}  |  "
            f"MSE {r.reconstruction_error:.4f}{cut}  ->  {'correct' if r.correct else 'WRONG'} ({r.outcome})"),
            fg=GOOD if r.correct else (WARN if r.outcome == "FP" else BAD))


def open_replay_window(master, pipeline_provider=None, live_running=None):
    return ReplayDemoWindow(master, pipeline_provider=pipeline_provider, live_running=live_running)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    csv_path = argv[0] if argv else None
    app = ReplayDemoWindow(None, csv_path=csv_path, standalone=True)
    app.win.mainloop()


if __name__ == "__main__":
    main()
