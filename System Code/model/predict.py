import os
import json
import joblib
import numpy as np
import tensorflow as tf

# Heavy-tailed columns the training script log1p-transforms before scaling.
# Only columns whose names appear in config.json's feature_names are touched,
# so models exported with generic names (feature_0 ...) are left unchanged,
# exactly as in training.
SKEWED_FEATURES = {
    "duration", "src_bytes", "dst_bytes",
    "src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes",
    "total_bytes", "total_pkts", "byte_rate", "pkt_rate",
}


class MADGANPredictor:
    def __init__(self, model_dir="."):
        self.model_dir = model_dir
        with open(os.path.join(model_dir, "config.json"), "r") as f:
            self.config = json.load(f)

        schema = self.config.get("data_schema", {})
        self.feature_names = list(schema.get("feature_names", []))
        self.log1p_indices = [
            i for i, name in enumerate(self.feature_names) if name in SKEWED_FEATURES
        ]

        self.scaler = joblib.load(os.path.join(model_dir, "feature_scaler.pkl"))
        self.err_scaler = joblib.load(os.path.join(model_dir, "error_scaler.pkl"))
        # The Generator is the full autoencoder (features -> latent -> features).
        # The Encoder is only its first half, kept for inspecting latent vectors.
        self.encoder = tf.keras.models.load_model(os.path.join(model_dir, "encoder.keras"))
        self.generator = tf.keras.models.load_model(os.path.join(model_dir, "generator.keras"))
        self.iso_forest = joblib.load(os.path.join(model_dir, "isolation_forest.pkl"))
        self.threshold = float(joblib.load(os.path.join(model_dir, "threshold.pkl")))
        self.features_count = int(getattr(self.scaler, "n_features_in_", len(self.feature_names)))

    def preprocess(self, X_raw):
        """Raw flow features -> log1p on skewed columns -> feature scaler."""
        X = np.asarray(X_raw, dtype=np.float64)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        if X.shape[1] != self.features_count:
            raise ValueError(
                f"Expected {self.features_count} features {self.feature_names}, got {X.shape[1]}"
            )
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        if self.log1p_indices:
            X = X.copy()
            X[:, self.log1p_indices] = np.log1p(np.clip(X[:, self.log1p_indices], 0.0, None))
        return self.scaler.transform(X)

    def predict(self, X_raw):
        # 1. Log-transform + feature scaling (same as training preprocess)
        X_scaled = self.preprocess(X_raw)

        # 2. Reconstruction: training feeds scaled features straight into the Generator
        reconstructions = self.generator.predict(X_scaled, verbose=0)

        # 3. Reconstruction error (MSE per row)
        rec_errors = np.mean(np.square(X_scaled - reconstructions), axis=1, keepdims=True)

        # 4. Scale reconstruction errors
        scaled_errors = self.err_scaler.transform(rec_errors)

        # 5. Anomaly score exactly as in training: -decision_function
        #    (higher = more anomalous; the threshold was chosen on this scale)
        anomaly_scores = -self.iso_forest.decision_function(scaled_errors)

        # 6. Thresholding (training uses a strict ">")
        predictions = (anomaly_scores > self.threshold).astype(int)

        return {
            "predictions": predictions,
            "anomaly_scores": anomaly_scores,
            "reconstruction_errors": rec_errors.ravel(),
            "scaled_errors": scaled_errors.ravel()
        }
