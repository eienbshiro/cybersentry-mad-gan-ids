"""
traffic_worker.py
------------------
Runs MAD-GAN inference on a background thread, so a model.predict()
call never freezes the Tkinter UI. Results are handed off through a
thread-safe queue.Queue; the UI polls that queue on the main thread
via root.after(), which is the only safe way to touch Tkinter widgets
from outside the main thread.

MAD-GAN scores each row independently (no sequence window needed), so
this worker just streams rows through as they arrive.

Usage from the UI (see dashboard_integration.md for the full patch):

    from backend.madgan_manager import MADGANManager
    from backend.feature_pipeline import CSVFeatureSource
    from backend.traffic_worker import TrafficWorker

    manager = MADGANManager(model_dir="model")   # resolves to System Code/model

    source = CSVFeatureSource("data/offline_test.csv", manager.feature_names)

    worker = TrafficWorker(manager, source)
    worker.start()

    def poll():
        for result_row in worker.drain():
            update_dashboard_row(result_row)   # your existing table code
        root.after(200, poll)

    poll()
"""

import queue
import threading
import time

import numpy as np


class TrafficWorker:
    def __init__(self, madgan_manager, feature_source, poll_interval=0.5):
        self.madgan_manager = madgan_manager
        self.feature_source = feature_source
        self.poll_interval = poll_interval

        self._queue = queue.Queue()
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def drain(self):
        """Call from the Tkinter main thread (e.g. inside root.after loop).
        Returns a list of result rows produced since the last drain()."""
        results = []
        try:
            while True:
                results.append(self._queue.get_nowait())
        except queue.Empty:
            pass
        return results

    def _run(self):
        for row in self.feature_source:
            if self._stop_event.is_set():
                return

            X = np.array([row], dtype=float)  # MAD-GAN scores one row at a time

            try:
                result = self.madgan_manager.predict(X)
            except Exception as exc:
                self._queue.put({"error": str(exc)})
                continue

            prediction = int(result["predictions"][0])
            score = float(result["scores"][0])

            self._queue.put({
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "prediction": prediction,       # 0 = normal, 1 = anomaly
                "score": score,                 # anomaly score, higher = worse
                "raw": {k: v[0] for k, v in result["raw"].items()},
            })

            if self.poll_interval:
                time.sleep(self.poll_interval)
