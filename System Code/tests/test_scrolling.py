"""Wheel-scroll routing (frontend/responsive_layout.py), with real Tk widgets."""
import os
import sys
import tkinter as tk
import unittest
from tkinter import ttk

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend"))
import responsive_layout as R  # noqa: E402


class _Under:
    """Stands in for event.widget: winfo_containing() returns the widget "under the pointer",
    so the test does not depend on which window happens to be on top of the screen.
    (The real-pointer behaviour was tested separately with Windows wheel events.)"""
    def __init__(self, widget):
        self._w = widget

    def winfo_containing(self, x, y):
        return self._w


class FakeEvent:
    def __init__(self, widget, delta):
        self.widget, self.delta = _Under(widget), delta
        self.x_root = self.y_root = 0


class ScrollRoutingTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.geometry("600x300+50+50")
        self.page = R.create_scrollable_page(self.root, "#000000", design_height=1200)
        self.label = tk.Label(self.page, text="content", bg="#123456")
        self.label.place(x=20, y=20, width=200, height=40)
        self.root.update()

    def tearDown(self):
        self.root.destroy()

    def test_label_on_page_routes_to_page_canvas(self):
        self.assertIs(R._scroll_target_for(self.label), self.page.scroll_canvas)

    def test_wheel_over_content_scrolls_the_page(self):
        canvas = self.page.scroll_canvas
        self.root.lift(); self.root.update()
        R._on_wheel(FakeEvent(self.label, -120))
        self.root.update()
        self.assertGreater(canvas.yview()[0], 0.0)

    def test_small_touchpad_deltas_accumulate(self):
        canvas = self.page.scroll_canvas
        self.root.lift(); self.root.update()
        for _ in range(3):
            R._on_wheel(FakeEvent(self.label, -30))
        self.assertEqual(canvas.yview()[0], 0.0)          # 90 < one notch
        R._on_wheel(FakeEvent(self.label, -30))
        self.root.update()
        self.assertGreater(canvas.yview()[0], 0.0)        # 120 reached

    def test_overflowing_inner_canvas_scrolls_itself(self):
        inner = tk.Canvas(self.page, height=60)
        bar = tk.Scrollbar(self.page, command=inner.yview)
        inner.configure(yscrollcommand=bar.set, scrollregion=(0, 0, 100, 600))
        inner.place(x=20, y=100, width=200, height=60)
        self.root.update()
        self.assertIs(R._scroll_target_for(inner), inner)

    def test_non_overflowing_inner_canvas_gives_wheel_to_page(self):
        inner = tk.Canvas(self.page, height=60)
        bar = tk.Scrollbar(self.page, command=inner.yview)
        inner.configure(yscrollcommand=bar.set, scrollregion=(0, 0, 100, 10))
        inner.place(x=20, y=100, width=200, height=60)
        self.root.update()
        self.assertIs(R._scroll_target_for(inner), self.page.scroll_canvas)

    def test_treeview_keeps_its_own_wheel(self):
        tv = ttk.Treeview(self.page, height=2)
        bar = ttk.Scrollbar(self.page, command=tv.yview)
        tv.configure(yscrollcommand=bar.set)
        for i in range(30):
            tv.insert("", "end", text=str(i))
        tv.place(x=250, y=20, width=200, height=80)
        self.root.update()
        self.assertIs(R._scroll_target_for(tv), tv)
        start = self.page.scroll_canvas.yview()[0]
        R._on_wheel(FakeEvent(tv, -120))
        self.assertEqual(self.page.scroll_canvas.yview()[0], start)   # page not scrolled

    def test_handler_installed_once(self):
        R.create_scrollable_page(self.root, "#000000")
        self.assertTrue(self.root._cs_wheel_installed)


if __name__ == "__main__":
    unittest.main()
