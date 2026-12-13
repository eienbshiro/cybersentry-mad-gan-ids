# test_writer.py
import time
import random
from datetime import datetime
from backend.log_store import data_store 
import os
import sys

# Get current directory (System Code) and append backend folder directly
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(CURRENT_DIR, "backend")

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from log_store import data_store

SIMULATED_PREFIX = "SIMULATED"


def simulated_feed_enabled(argv=None):
    """
    The random test feed is OFF unless explicitly requested with the
    --simulated-feed argument or CYBERSENTRY_SIMULATED_FEED=1. Its records
    are random, not model output, so they must never mix silently with
    real detections.
    """
    argv = sys.argv if argv is None else argv
    return "--simulated-feed" in argv or os.environ.get("CYBERSENTRY_SIMULATED_FEED") == "1"


def run_test_writer():
    print("[*] Starting SIMULATED test packet writer (random values, not model output)...")
    while True:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Simulate traffic result (random; labelled SIMULATED everywhere)
        is_anomaly = random.choice([True, False, True]) # Heavy on anomaly
        label = f"{SIMULATED_PREFIX} ANOMALY (DoS)" if is_anomaly else f"{SIMULATED_PREFIX} NORMAL"
        dr_score = round(random.uniform(0.08, 0.25) if is_anomaly else random.uniform(0.01, 0.04), 4)

        # 1. Print to console (what you currently see)
        print(f"Logged: {timestamp[-8:]} | {label} | Score: {dr_score}")

        # 2. Append to shared log_store (Required for CyberSentry UI)
        data_store.add_packet_result(
            timestamp=timestamp,
            classification=label,
            dr_score=dr_score,
            log_entry=f"Simulated test packet | {label} | DR-Score={dr_score}"
        )

        time.sleep(1)

if __name__ == "__main__":
    run_test_writer()