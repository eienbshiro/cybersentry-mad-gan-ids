import os
import numpy as np
from inference_pipeline import CyberSentryInferencePipeline

class MADGANManager:
    def __init__(self, model_dir="model"):

        self.model_dir = model_dir
        self._pipeline = None

    def load(self):
        """Lazy-loads and caches the unified inference engine."""
        if self._pipeline is None:
            self._pipeline = CyberSentryInferencePipeline(model_dir=self.model_dir)
        return self._pipeline

    @property
    def feature_names(self):
        """Returns ordered feature names configured in data_schema."""
        pipeline = self.load()
        schema_names = pipeline.config.get("data_schema", {}).get("feature_names", None)
        if schema_names:
            return schema_names
        # Default fallback feature ordering if names are not explicitly defined in config
        return [f"feature_{i}" for i in range(pipeline.features_count)]

    def predict(self, X_raw: np.ndarray):
        """
        Executes unified batch inference on a 2D array of raw feature rows (shape: N, features_count from config.json).

        Returns:
            {
                "predictions": np.ndarray[int]    # 0 normal, 1 anomaly
                "scores":      np.ndarray[float]  # Isolation Forest decision score
                "raw": {
                    "reconstruction_errors": np.ndarray[float],
                    "validity_scores":       np.ndarray[float],
                }
            }
        """
        pipeline = self.load()
        results = pipeline.predict(X_raw)

        predictions = np.array([int(r["is_anomaly"]) for r in results], dtype=int)
        scores = np.array([r["anomaly_score"] for r in results], dtype=float)
        reconstruction_errors = np.array([r["reconstruction_error"] for r in results], dtype=float)
        validity_scores = np.array([r["validity_score"] for r in results], dtype=float)

        return {
            "predictions": predictions,
            "scores": scores,
            "raw": {
                "reconstruction_errors": reconstruction_errors,
                "validity_scores": validity_scores,
            },
        }