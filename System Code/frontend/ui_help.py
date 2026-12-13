"""
ui_help.py - small "(?)" help icons with hover tooltips, shared by dashboard.py and
CyberSentry_single.py (drawing helper only, like responsive_layout.py).

The tooltip is a borderless Toplevel window, so it is never clipped by panels or canvases,
and it is kept inside the screen. It appears on hover and disappears when the cursor leaves.
"""
import tkinter as tk

TIP_BG = "#0B2236"
TIP_FG = "#E8EEF4"
TIP_BORDER = "#2385C6"
ICON_FG = "#8FC7EE"
WRAP_PX = 340


class Tooltip:
    def __init__(self, widget, text):
        self.widget, self.text, self.tip = widget, text, None
        widget.bind("<Enter>", self.show, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")
        widget.bind("<Destroy>", self.hide, add="+")

    def show(self, _event=None):
        if self.tip is not None or not self.text:
            return
        tip = tk.Toplevel(self.widget)
        tip.wm_overrideredirect(True)
        try:
            tip.attributes("-topmost", True)
        except tk.TclError:
            pass
        frame = tk.Frame(tip, bg=TIP_BORDER, padx=1, pady=1)
        frame.pack()
        tk.Label(frame, text=self.text, bg=TIP_BG, fg=TIP_FG, justify="left", wraplength=WRAP_PX,
                 font=("Segoe UI", 9), padx=9, pady=6).pack()
        tip.update_idletasks()
        w, h = tip.winfo_reqwidth(), tip.winfo_reqheight()
        sw, sh = tip.winfo_screenwidth(), tip.winfo_screenheight()
        x = self.widget.winfo_rootx() + self.widget.winfo_width() + 6
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        if x + w > sw - 8:                       # keep inside the screen
            x = max(self.widget.winfo_rootx() - w - 6, 8)
        if y + h > sh - 48:                      # above the taskbar
            y = max(self.widget.winfo_rooty() - h - 4, 8)
        tip.wm_geometry(f"+{x}+{y}")
        self.tip = tip

    def hide(self, _event=None):
        if self.tip is not None:
            try:
                self.tip.destroy()
            except tk.TclError:
                pass
            self.tip = None


def help_icon(parent, text, bg, size=11):
    """A small "(?)" label with a tooltip. Returns the label (pack/place/grid it yourself)."""
    icon = tk.Label(parent, text="(?)", bg=bg, fg=ICON_FG, cursor="question_arrow",
                    font=("Segoe UI", size, "bold"), bd=0, padx=0, pady=0)
    icon.tooltip = Tooltip(icon, text)
    return icon


def place_help(parent, text, x, y, bg, size=11):
    """Place a help icon at absolute (x, y) in a place-managed parent."""
    icon = help_icon(parent, text, bg, size)
    icon.place(x=x, y=y)
    return icon


def titled_row(parent, title, help_text, bg, fg, font):
    """A frame with the title label and, if help_text is given, a help icon right after it."""
    row = tk.Frame(parent, bg=bg)
    tk.Label(row, text=title, bg=bg, fg=fg, font=font, anchor="w").pack(side="left")
    if help_text:
        help_icon(row, help_text, bg).pack(side="left", padx=(6, 0))
    return row
