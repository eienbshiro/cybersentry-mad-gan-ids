"""
chart_labels.py - legend and axis caption shown under each chart in dashboard.py and
CyberSentry_single.py (drawing helper only; it never reads or changes chart data).

A caption is ordinary Tk labels outside the plotting canvas, so it never hides plotted
values and stays visible when the window is resized.
"""
import tkinter as tk
import tkinter.font  # noqa: F401  (tk.font.Font for measuring legend text)

CAPTION_FONT = ("Segoe UI", 8)


def chart_caption(parent, bg, fg, legend=(), x_axis=None, y_axis=None, note=None, wrap=470):
    """legend: [(colour, text)]; returns a Frame (pack/place it yourself)."""
    frame = tk.Frame(parent, bg=bg)
    if legend:
        # Wrap legend entries onto more rows when they would not fit the given width.
        measure = tk.font.Font(font=CAPTION_FONT) if hasattr(tk, "font") else None
        row, used = None, wrap + 1
        for colour, text in legend:
            need = 24 + (measure.measure(text) if measure else 6 * len(text))
            if used + need > wrap:
                row, used = tk.Frame(frame, bg=bg), 0
                row.pack(anchor="w", fill="x")
            tk.Label(row, text="■", fg=colour, bg=bg, font=("Segoe UI", 10)).pack(side="left")
            tk.Label(row, text=text, fg=fg, bg=bg, font=CAPTION_FONT).pack(side="left", padx=(1, 10))
            used += need
    axes = []
    if x_axis:
        axes.append(f"X-axis: {x_axis}")
    if y_axis:
        axes.append(f"Y-axis: {y_axis}")
    def fit(event):
        # wrap at the label's real width when the panel is narrower than `wrap` (small windows)
        width = min(wrap, max(event.width - 4, 80))
        if int(event.widget.cget("wraplength")) != width:
            event.widget.configure(wraplength=width)
    if axes:
        lbl = tk.Label(frame, text="   |   ".join(axes), fg=fg, bg=bg, font=CAPTION_FONT, anchor="w",
                       justify="left", wraplength=wrap)
        lbl.pack(anchor="w", fill="x")
        lbl.bind("<Configure>", fit, add="+")
    if note:
        lbl = tk.Label(frame, text=note, fg=fg, bg=bg, font=CAPTION_FONT, anchor="w", justify="left",
                       wraplength=wrap)
        lbl.pack(anchor="w", fill="x")
        lbl.bind("<Configure>", fit, add="+")
    return frame
