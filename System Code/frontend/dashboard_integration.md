# Integrating MAD-GAN into CyberSentry's UI

Folder layout:

```
Ui/
    dashboard.py
    reports.py
    visualization.py
    login.py
    responsive_layout.py
    Cybersentry.png
backend/
    madgan_manager.py
    feature_pipeline.py
    traffic_worker.py
    log_store.py
    offline_evaluation.py
    models/madgan/        <- discriminator.keras, encoder.keras, generator.keras,
                              error_scaler.pkl, feature_scaler.pkl, isolation_forest.pkl,
                              threshold.pkl, config.json, predict.py
data/
    live_test_replay.csv  <- unlabeled feature rows, feeds the live dashboard
    ton_iot_test.csv      <- feature_0..40 + a "label" column, feeds reports.py
    live_log.csv          <- written automatically by the live worker
```

Three pages, three different relationships to the model — this matters
because the pages run as **separate OS processes** (each page's
`open_page()` calls `subprocess.Popen` and destroys its own window),
so nothing in memory can be shared between them. `log_store.py`'s CSV
file is the bridge.

| Page | Ch. III basis | Data source | Needs live process sharing? |
|---|---|---|---|
| `dashboard.py` | Functional Requirements: live dashboard, DR-Score/Timestamp/Flagged Traffic display | Live/replayed traffic via `TrafficWorker` | No — it's the writer |
| `visualization.py` | Functional Requirements: chart-based visualization panel (DR-Score Graph, Timeline Chart, Anomaly Severity, Traffic Instance) | Reads `data/live_log.csv` | No — reads what dashboard wrote |
| `reports.py` | Operational Definition of Terms: *"Confusion Matrix is a classification output table generated after **offline testing**"*; Model Evaluation (Accuracy, Precision, Recall, F1, FPR, FNR, ROC-AUC) | One-off `offline_evaluation.py` run against a **labeled** TON_IoT test CSV | No — independent batch job |

---

## 1. `dashboard.py` — live monitoring

### `__init__`
```python
from backend.madgan_manager import MADGANManager
from backend.feature_pipeline import CSVFeatureSource
from backend.traffic_worker import TrafficWorker
from backend import log_store

# after self.root.configure(bg=self.BG)
self.madgan = MADGANManager(model_dir="backend/models/madgan")
self.worker = None
self.anomaly_rows = []
self.flagged_rows = []
```

### `show_dashboard()` — wire the existing empty panels

`create_dashboard_panel(...)` already returns the panel `Frame`; today
its return value is discarded for "Control actions", "DR-Score",
"Timestamp", and "Live detection results". Capture it:

```python
control_panel = self.create_dashboard_panel(dashboard, "Control actions", 0, 2, height=60)
tk.Button(control_panel, text="Start monitoring", command=self.start_monitoring).pack(side="left", padx=6, pady=6)
tk.Button(control_panel, text="Stop", command=self.stop_monitoring).pack(side="left", padx=6, pady=6)

self.dr_score_panel = self.create_dashboard_panel(dashboard, "DR-Score", 3, 0, height=85)
self.timestamp_panel = self.create_dashboard_panel(dashboard, "Timestamp", 3, 1, height=85)
self.live_result_panel = self.create_dashboard_panel(dashboard, "Live detection results", 3, 2, height=85)

self.dr_score_label = tk.Label(self.dr_score_panel, text="--", font=self.text_font, fg=self.TEXT, bg=self.DARK_BLUE)
self.dr_score_label.pack(expand=True)
self.timestamp_label = tk.Label(self.timestamp_panel, text="--", font=self.text_font, fg=self.TEXT, bg=self.DARK_BLUE)
self.timestamp_label.pack(expand=True)
self.live_result_label = tk.Label(self.live_result_panel, text="--", font=self.text_font, fg=self.TEXT, bg=self.DARK_BLUE)
self.live_result_label.pack(expand=True)
```

Keep a reference to the flagged-traffic table's canvas too (it's
created inside `create_flagged_traffic_table`, bound via
`canvas.bind("<Configure>", ...draw_flagged_table...)`):

```python
self.flagged_canvas = None  # set inside create_flagged_traffic_table, see below
```

In `create_flagged_traffic_table`, after `canvas = tk.Canvas(...)`, add:
```python
self.flagged_canvas = canvas
```

### New methods

```python
def start_monitoring(self):
    if self.worker:
        return
    source = CSVFeatureSource(
        "data/live_test_replay.csv",
        self.madgan.feature_names,
        delay_seconds=0.2,
    )
    self.worker = TrafficWorker(self.madgan, source)
    self.worker.start()
    self._poll_worker()

def stop_monitoring(self):
    if self.worker:
        self.worker.stop()
        self.worker = None

def _poll_worker(self):
    if not self.worker:
        return
    for result in self.worker.drain():
        if "error" in result:
            print("Model error:", result["error"])
            continue
        log_store.append_result(result)          # <- makes it visible to visualization.py
        self.anomaly_rows.append(result)
        if result["prediction"] == 1:
            self.flagged_rows.append(result)
        self._refresh_live_panels(result)
    self.root.after(200, self._poll_worker)

def _refresh_live_panels(self, result):
    self.dr_score_label.config(text=f"{result['score']:.4f}")
    self.timestamp_label.config(text=result["timestamp"])
    self.live_result_label.config(text="ANOMALY" if result["prediction"] == 1 else "Normal")
    if self.flagged_canvas:
        self.draw_flagged_table(
            self.flagged_canvas,
            self.flagged_canvas.winfo_width(),
            self.flagged_canvas.winfo_height(),
            rows=self.flagged_rows,
        )
```

`draw_flagged_table` needs a `rows=None` parameter added and text
drawn per row inside its existing grid-line loop (grid lines stay
exactly as they are today — just add `canvas.create_text(...)` calls
for each row's timestamp/score using the same `col_widths`/`row_height`
variables already computed there).

**Important honesty note for the "DR-Score" label**: what's displayed
is `anomaly_scores` from `predict.py` — reconstruction-error-based
Isolation Forest score, not the thesis's discriminator+reconstruction
DR-Score (Eq. 4). Either relabel the panel (e.g. "Anomaly score") or
extend `predict.py` to run `discriminator.keras` and combine losses
per the thesis formula before calling this a DR-Score.

---

## 2. `visualization.py` — the four chart panels

`create_chart_panel()` currently draws a title Label + an empty
`DARK_BLUE` Frame with just a 5px accent bar — no drawing code exists.
Have it return a `Canvas` instead of a bare `Frame` so you can draw on it:

```python
def create_chart_panel(self, title, x, y, width, height):
    tk.Label(self.root, text=title, bg=self.BG, fg=self.TEXT, font=self.small_text_font).place(x=x, y=y - 22)

    panel = tk.Frame(self.root, bg=self.DARK_BLUE)
    panel.place(x=x, y=y, width=width, height=height)
    tk.Frame(panel, bg=self.ACCENT).place(x=0, y=0, width=5, height=height)

    canvas = tk.Canvas(panel, bg=self.DARK_BLUE, highlightthickness=0)
    canvas.place(x=10, y=0, width=width - 15, height=height)
    return canvas
```

```python
def create_visualization_panels(self):
    from backend import log_store

    self.dr_score_canvas = self.create_chart_panel("DR-Score Graph", x=312, y=225, width=500, height=300)
    self.timeline_canvas = self.create_chart_panel("Timeline Chart", x=830, y=225, width=500, height=300)
    self.severity_canvas = self.create_chart_panel("Anomaly Severity Visualization", x=312, y=570, width=500, height=300)
    self.traffic_canvas = self.create_chart_panel("Traffic Instance Visualization", x=830, y=570, width=500, height=300)

    self._refresh_charts()

def _refresh_charts(self):
    from backend import log_store
    rows = log_store.read_recent(n=200)

    self._draw_line_chart(self.dr_score_canvas, [float(r["score"]) for r in rows], color=self.ACCENT)
    self._draw_timeline(self.timeline_canvas, rows)
    self._draw_severity_bars(self.severity_canvas, rows)
    self._draw_traffic_split(self.traffic_canvas, rows)

    self.root.after(1000, self._refresh_charts)
```

Add plotting helpers in the same hand-drawn-`Canvas` style already
used in `dashboard.py`'s `draw_anomaly_table`/`draw_flagged_table`
(no matplotlib dependency needed):

```python
def _draw_line_chart(self, canvas, values, color):
    canvas.delete("all")
    if len(values) < 2:
        return
    w, h = canvas.winfo_width(), canvas.winfo_height()
    lo, hi = min(values), max(values) or 1
    step = w / (len(values) - 1)
    points = []
    for i, v in enumerate(values):
        x = i * step
        y = h - ((v - lo) / (hi - lo + 1e-9)) * h
        points.extend([x, y])
    canvas.create_line(*points, fill=color, width=1.5)

def _draw_timeline(self, canvas, rows):
    canvas.delete("all")
    w, h = canvas.winfo_width(), canvas.winfo_height()
    if not rows:
        return
    step = w / max(len(rows) - 1, 1)
    for i, r in enumerate(rows):
        x = i * step
        color = "#E24B4A" if int(r["prediction"]) == 1 else "#639922"
        canvas.create_oval(x - 2, h / 2 - 2, x + 2, h / 2 + 2, fill=color, outline="")

def _draw_severity_bars(self, canvas, rows):
    canvas.delete("all")
    w, h = canvas.winfo_width(), canvas.winfo_height()
    buckets = {"Low": 0, "Medium": 0, "High": 0}
    for r in rows:
        if int(r["prediction"]) != 1:
            continue
        score = float(r["score"])
        if score < 0:
            buckets["Low"] += 1
        elif score < 0.2:
            buckets["Medium"] += 1
        else:
            buckets["High"] += 1
    bar_w = w / 3
    max_count = max(buckets.values()) or 1
    for i, (label, count) in enumerate(buckets.items()):
        bar_h = (count / max_count) * (h - 20)
        canvas.create_rectangle(i * bar_w + 10, h - bar_h, (i + 1) * bar_w - 10, h, fill=self.ACCENT)
        canvas.create_text(i * bar_w + bar_w / 2, h - bar_h - 10, text=str(count), fill=self.TEXT)
        canvas.create_text(i * bar_w + bar_w / 2, h - 5, text=label, fill=self.TEXT, anchor="s")

def _draw_traffic_split(self, canvas, rows):
    canvas.delete("all")
    w, h = canvas.winfo_width(), canvas.winfo_height()
    total = len(rows) or 1
    anomalies = sum(1 for r in rows if int(r["prediction"]) == 1)
    normal = total - anomalies
    anomaly_w = (anomalies / total) * w
    canvas.create_rectangle(0, h / 2 - 20, anomaly_w, h / 2 + 20, fill="#E24B4A")
    canvas.create_rectangle(anomaly_w, h / 2 - 20, w, h / 2 + 20, fill="#639922")
    canvas.create_text(w / 2, h / 2 + 40, text=f"{anomalies} anomaly / {normal} normal", fill=self.TEXT)
```

The severity thresholds above (`< 0`, `< 0.2`, else) are placeholders
— set them from `threshold.pkl`'s actual value (`-0.1425` in the
uploaded bundle) and your own sense of what counts as "high severity"
once you've seen real score distributions; nothing in the thesis
specifies exact severity cutoffs.

---

## 3. `reports.py` — offline evaluation against the labeled test set

This page needs **no live worker at all** — its data is described as
"generated after offline testing." Run the evaluation once (on page
load or on a button click) and fill in existing labels/frames.

### `__init__` / `build_ui`
```python
from backend.madgan_manager import MADGANManager
from backend import offline_evaluation

# after self.build_ui() line in __init__, or at the top of build_ui()
self.madgan = MADGANManager(model_dir="backend/models/madgan")
self.evaluation = None  # populated by run_evaluation()
```

### Wire `create_confusion_matrix`

The four `matrix_cells` are created in this fixed order:
`(235,45)=Actual Normal/Pred Normal (TN)`, `(605,45)=Actual Normal/Pred Anomaly (FP)`,
`(235,105)=Actual Anomaly/Pred Normal (FN)`, `(605,105)=Actual Anomaly/Pred Anomaly (TP)`.
Capture each `Frame` and add a count label:

```python
def create_confusion_matrix(self):
    # ... keep existing label/panel code unchanged ...

    matrix_cells = [(235, 45), (605, 45), (235, 105), (605, 105)]
    self.matrix_labels = []

    for x, y in matrix_cells:
        cell = tk.Frame(panel, bg=self.CELL_BG)
        cell.place(x=x, y=y, width=365, height=55)
        label = tk.Label(cell, text="--", bg=self.CELL_BG, fg=self.TEXT, font=self.text_font)
        label.pack(expand=True)
        self.matrix_labels.append(label)
    # order matches matrix_cells: [TN, FP, FN, TP]
```

### Wire `create_metrics`

```python
def create_metrics(self):
    metric_cards = [("Accuracy", 315, 425), ("Precision", 675, 425), ("Recall", 1035, 425),
                     ("F1-Score", 315, 615), ("ROC-AUC", 675, 615)]
    card_width, card_height = 350, 180
    self.metric_labels = {}

    for text, x, y in metric_cards:
        card = tk.Frame(self.root, bg=self.DARK_BLUE)
        card.place(x=x, y=y, width=card_width, height=card_height)
        tk.Label(card, text=text, bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font).place(relx=0.5, y=100, anchor="center")
        value_label = tk.Label(card, text="--", bg=self.DARK_BLUE, fg=self.TEXT, font=self.header_font)
        value_label.place(relx=0.5, y=150, anchor="center")
        self.metric_labels[text] = value_label

    fpr_card = tk.Frame(self.root, bg=self.DARK_BLUE)
    fpr_card.place(x=1035, y=615, width=350, height=180)
    tk.Label(fpr_card, text="False Positive Rate/False Negative Rate", bg=self.DARK_BLUE, fg=self.TEXT, font=self.small_text_font).place(relx=0.5, y=100, anchor="center")
    self.fpr_fnr_label = tk.Label(fpr_card, text="--", bg=self.DARK_BLUE, fg=self.TEXT, font=self.header_font)
    self.fpr_fnr_label.place(relx=0.5, y=150, anchor="center")
```

### Wire `create_logs_table`

Headers already read "Timestamps / Classification Results / DR-Score"
— for offline rows there's no capture timestamp, so use row index or
relabel to "Sample #" if that reads better; up to you. Capture the two
fixed row `Frame`s:

```python
def create_logs_table(self):
    # ... keep existing header code unchanged ...
    columns = [15, 365, 715]
    rows = [45, 85]
    self.log_row_labels = []

    for row_y in rows:
        row_labels = []
        for column_x in columns:
            cell = tk.Frame(table, bg=self.CELL_BG)
            cell.place(x=column_x, y=row_y, width=345, height=35)
            label = tk.Label(cell, text="--", bg=self.CELL_BG, fg=self.TEXT, font=self.small_text_font, anchor="w")
            label.place(x=8, rely=0.5, anchor="w")
            row_labels.append(label)
        self.log_row_labels.append(row_labels)
```

### Run the evaluation and populate everything

```python
def build_ui(self):
    self.create_header()
    self.create_sidebar()
    self.create_top_buttons()
    self.create_confusion_matrix()
    self.create_metrics()
    self.create_logs_table()
    make_responsive(self.root)
    self.run_evaluation()

def run_evaluation(self):
    self.evaluation = offline_evaluation.evaluate(
        self.madgan, "data/ton_iot_test.csv", label_column="label"
    )
    cm = self.evaluation["confusion_matrix"]
    for label, count in zip(self.matrix_labels, [cm["tn"], cm["fp"], cm["fn"], cm["tp"]]):
        label.config(text=str(count))

    self.metric_labels["Accuracy"].config(text=f"{self.evaluation['accuracy']:.2%}")
    self.metric_labels["Precision"].config(text=f"{self.evaluation['precision']:.2%}")
    self.metric_labels["Recall"].config(text=f"{self.evaluation['recall']:.2%}")
    self.metric_labels["F1-Score"].config(text=f"{self.evaluation['f1']:.2%}")
    self.metric_labels["ROC-AUC"].config(text=f"{self.evaluation['roc_auc']:.3f}")
    self.fpr_fnr_label.config(text=f"FPR {self.evaluation['fpr']:.2%} / FNR {self.evaluation['fnr']:.2%}")

    for row_labels, row in zip(self.log_row_labels, self.evaluation["rows"][:2]):
        row_labels[0].config(text=f"#{row['index']}")
        row_labels[1].config(text="Anomaly" if row["prediction"] == 1 else "Normal")
        row_labels[2].config(text=f"{row['score']:.4f}")
```

### `export_csv` / `export_pdf` / `generate_report`

These currently just `print(...)`. Point them at `self.evaluation`:

```python
def export_csv(self):
    import csv
    with open("cybersentry_evaluation.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["index", "prediction", "label", "score"])
        writer.writeheader()
        writer.writerows(self.evaluation["rows"])
```

`export_pdf` needs a PDF-writing library (e.g. `reportlab` or
`fpdf2`) — not included in `requirements.txt` today, so add one if
this is required for your Chapter III "downloadable detection
reports in both PDF and CSV formats" functional requirement.

---

## What's still a stub

- `feature_pipeline.LiveFeatureSource` — real packet/flow capture
  mapped to the 41 `feature_0..40` columns. Nothing in the uploaded
  files does this; it has to match whatever preprocessing produced the
  TON_IoT-derived training features.
- The Mininet + Dijkstra simulation (thesis Objective 3–4) — a third
  `feature_source` feeding the same `MADGANManager`, not built yet.
- `login.py`'s handoff to `dashboard.py` already works via
  `subprocess.Popen` — no changes needed there for this integration.
