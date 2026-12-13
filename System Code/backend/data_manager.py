import pandas as pd
from datetime import datetime

class CyberSentryDataStore:
    def __init__(self):
        # Real-Time Metrics & Counters
        self.accuracy = 0.0
        self.precision = 0.0
        self.recall = 0.0
        self.f1_score = 0.0
        self.roc_auc = 0.0
        
        # Confusion Matrix Counts
        self.tn = 0
        self.fp = 0
        self.fn = 0
        self.tp = 0
        
        # Chart statistics expected by GUI. "simulated" counts records from
        # the opt-in random test feed (test_writer.py), kept apart from real
        # model decisions. "replay_*" count model decisions on replayed,
        # labelled TON_IoT records (backend/replay_source.py), kept apart
        # from live-capture decisions.
        self.stats = {"normal": 0, "anomaly": 0, "simulated": 0, "replay_normal": 0, "replay_anomaly": 0}
        
        # Historical Buffers for Charts
        self.timestamps = []
        self.dr_scores = []
        self.traffic_counts = {"Normal": 0, "DoS/DDoS": 0, "PortScan": 0, "Other": 0}
        
        # Recent Log Records
        self.logs = []

        # Redesigned live pipeline (backend/live_engine.py): confirmed, deduplicated alerts
        # (newest first) and a snapshot of its processing metrics, refreshed every second.
        self.alerts = []
        self.live_metrics = {}

    def add_packet_result(self, timestamp, classification, dr_score, log_entry):
        """Called by LiveNetworkIDS packet callback."""
        self.timestamps.append(timestamp)
        self.dr_scores.append(dr_score)
        
        # Keep rolling window of last 20 points for charts
        self.timestamps = self.timestamps[-20:]
        self.dr_scores = self.dr_scores[-20:]
        
        if str(classification).startswith("SIMULATED"):
            self.stats["simulated"] += 1
        elif str(classification).startswith("REPLAY"):
            key = "replay_anomaly" if "ANOMALY" in str(classification) else "replay_normal"
            self.stats[key] = self.stats.get(key, 0) + 1
        elif classification == "NORMAL":
            self.stats["normal"] += 1
        else:
            self.stats["anomaly"] += 1
            
        self.logs.insert(0, (timestamp, classification, f"{dr_score:.4f}", log_entry))
        self.logs = self.logs[:100]

    def update_from_inference_batch(self, timestamps, scores, predictions, true_labels=None):
        """Update metrics and buffers when new inference batches arrive."""
        self.timestamps.extend(timestamps)
        self.dr_scores.extend(scores)
        
        self.timestamps = self.timestamps[-20:]
        self.dr_scores = self.dr_scores[-20:]
        
        for ts, score, pred in zip(timestamps, scores, predictions):
            status = "NORMAL" if pred == 0 else "ANOMALY"
            if pred == 0:
                self.stats["normal"] += 1
            else:
                self.stats["anomaly"] += 1
            self.logs.insert(0, (ts, status, f"{score:.4f}"))
            
        self.logs = self.logs[:100]

# Global instance accessible across GUI and backend components
data_store = CyberSentryDataStore()