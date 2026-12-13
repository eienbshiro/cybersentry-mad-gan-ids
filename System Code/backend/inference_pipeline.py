import os
import json
import joblib
import numpy as np
import tensorflow as tf


class CyberSentryInferencePipeline:
    DEFAULT_FEATURE_COUNT = 41
    DEFAULT_LATENT_DIM = 128

    DEFAULT_THRESHOLD = -0.12378400474252693

    def __init__(self, model_dir=None):
        base_dir = os.path.dirname(os.path.abspath(__file__))

        if model_dir is None or model_dir == "model":
            possible_model_dir = os.path.abspath(os.path.join(base_dir, "..", "model"))
            self.model_dir = possible_model_dir if os.path.exists(possible_model_dir) \
                else os.path.abspath(os.path.join(base_dir, "model"))
        else:
            self.model_dir = os.path.abspath(model_dir)

        if not os.path.isdir(self.model_dir):
            raise FileNotFoundError(f"Model directory not found: {self.model_dir}")

        print(f"[*] Model directory: {self.model_dir}")

        self.config = {}
        config_path = os.path.join(self.model_dir, "config.json")
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                self.config = json.load(f)

        data_schema = self.config.get("data_schema", {})
        model_parameters = self.config.get("model_parameters", {})

        self.features_count = int(data_schema.get("features_count", self.DEFAULT_FEATURE_COUNT))
        self.latent_dim = int(data_schema.get("latent_dim", self.DEFAULT_LATENT_DIM))
        self.threshold = float(model_parameters.get("threshold", self.DEFAULT_THRESHOLD))
        self.feature_names = list(data_schema.get("feature_names", []))

        LOG1P_COLUMNS = {
            "duration", "src_bytes", "dst_bytes",
            "src_pkts", "src_ip_bytes", "dst_pkts", "dst_ip_bytes",
            "total_bytes", "total_pkts", "byte_rate", "pkt_rate",
        }
        self._log1p_indices = [
            i for i, name in enumerate(self.feature_names) if name in LOG1P_COLUMNS
        ]
        if self.feature_names and not self._log1p_indices:
            print(
                "[WARNING] None of config.json's feature_names matched the "
                "expected log1p columns -- if this model was trained with "
                "log1p-transformed inputs, scores will be wrong. Check "
                "feature_names against the training notebook's skewed_features."
            )

        scaler_path = os.path.join(self.model_dir, "feature_scaler.pkl")
        if not os.path.exists(scaler_path):
            raise FileNotFoundError(f"Missing feature scaler: {scaler_path}")
        self.scaler = joblib.load(scaler_path)

        scaler_feature_count = getattr(self.scaler, "n_features_in_", None)
        if scaler_feature_count is not None and scaler_feature_count != self.features_count:
            raise ValueError(
                "Scaler/model feature mismatch: "
                f"config expects {self.features_count}, scaler expects {scaler_feature_count}."
            )

        err_scaler_path = os.path.join(self.model_dir, "error_scaler.pkl")
        if not os.path.exists(err_scaler_path):
            raise FileNotFoundError(
                f"Missing reconstruction-error scaler: {err_scaler_path}. "
                "The Isolation Forest was trained on error_scaler.transform(mse), "
                "not on raw reconstruction error -- inference is meaningless without it."
            )
        self.error_scaler = joblib.load(err_scaler_path)

        # =========================================================
        # ISOLATION FOREST
        # =========================================================
        iso_forest_path = os.path.join(self.model_dir, "isolation_forest.pkl")
        if not os.path.exists(iso_forest_path):
            raise FileNotFoundError(f"Missing Isolation Forest: {iso_forest_path}")
        self.iso_forest = joblib.load(iso_forest_path)

        self.iso_feature_count = getattr(self.iso_forest, "n_features_in_", None)
        if self.iso_feature_count != 1:
            raise ValueError(
                "This corrected pipeline assumes the Isolation Forest was trained "
                f"on the single scaled-reconstruction-error feature, but it reports "
                f"n_features_in_={self.iso_feature_count}."
            )

        threshold_path = os.path.join(self.model_dir, "threshold.pkl")
        if os.path.exists(threshold_path):
            loaded_threshold = joblib.load(threshold_path)
            try:
                self.threshold = float(loaded_threshold)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Invalid threshold in {threshold_path}: {loaded_threshold!r}") from exc

        generator_h5_path = os.path.join(self.model_dir, "generator.h5")
        generator_keras_path = os.path.join(self.model_dir, "generator.keras")
        if os.path.exists(generator_h5_path):
            generator_path = generator_h5_path
        elif os.path.exists(generator_keras_path):
            generator_path = generator_keras_path
        else:
            raise FileNotFoundError(
                f"Generator model not found. Expected either:\n  {generator_h5_path}\n  {generator_keras_path}"
            )
        self.generator = tf.keras.models.load_model(generator_path)

        discriminator_path = os.path.join(self.model_dir, "discriminator.keras")
        if os.path.exists(discriminator_path):
            self.discriminator = tf.keras.models.load_model(discriminator_path)
        else:
            self.discriminator = None
            print("[WARNING] discriminator.keras was not found. DR-Score will use only the reconstruction component.")

        print("[+] CyberSentry inference pipeline loaded successfully (corrected scoring).")
        print(f"    Features: {self.features_count}  IF threshold: {self.threshold:.9f}")


    def preprocess(self, input_data: np.ndarray) -> np.ndarray:
        input_data = np.asarray(input_data, dtype=np.float32)
        if input_data.ndim == 1:
            input_data = input_data.reshape(1, -1)
        if input_data.ndim != 2 or input_data.shape[1] != self.features_count:
            raise ValueError(
                f"Input data must have shape (N, {self.features_count}). Received shape: {input_data.shape}"
            )
        input_data = np.nan_to_num(input_data, nan=0.0, posinf=0.0, neginf=0.0)

        if self._log1p_indices:
            input_data = input_data.copy()
            cols = self._log1p_indices
            input_data[:, cols] = np.log1p(np.clip(input_data[:, cols], 0.0, None))

        scaled = np.asarray(self.scaler.transform(input_data), dtype=np.float32)
        return np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0)

    def predict(self, raw_features):
        data_np = np.asarray(raw_features, dtype=np.float32)
        if data_np.ndim == 1:
            data_np = data_np.reshape(1, -1)
        if data_np.ndim != 2 or data_np.shape[1] != self.features_count:
            raise ValueError(f"Expected (N, {self.features_count}), got {data_np.shape}")
        if data_np.shape[0] == 0:
            return []

        scaled_data = self.preprocess(data_np)

        reconstructed = np.asarray(self.generator.predict(scaled_data, verbose=0), dtype=np.float32)
        if reconstructed.shape != scaled_data.shape:
            raise ValueError(
                f"Generator output shape mismatch: input={scaled_data.shape}, output={reconstructed.shape}"
            )

        diff = scaled_data - reconstructed
        mse_error = np.mean(np.square(diff), axis=1).astype(np.float64)
        mse_error = np.nan_to_num(mse_error, nan=0.0, posinf=0.0, neginf=0.0)

        scaled_error = self.error_scaler.transform(mse_error.reshape(-1, 1))
        scaled_error = np.nan_to_num(scaled_error, nan=0.0, posinf=0.0, neginf=0.0)

        anomaly_score = -self.iso_forest.decision_function(scaled_error)
        anomaly_score = np.nan_to_num(anomaly_score, nan=0.0, posinf=0.0, neginf=0.0)

        predictions = (anomaly_score > self.threshold).astype(np.int8)

        reconstruction_component = np.clip(mse_error / (1.0 + mse_error), 0.0, 1.0)
        if self.discriminator is not None:
            disc_out = np.asarray(
                self.discriminator.predict(scaled_data, verbose=0), dtype=np.float64
            ).reshape(-1)
            disc_out = np.nan_to_num(disc_out, nan=0.0, posinf=1.0, neginf=0.0)
            validity_score = np.clip(disc_out, 0.0, 1.0)
            discrimination_component = 1.0 - validity_score
        else:
            validity_score = np.zeros(len(data_np), dtype=np.float64)
            discrimination_component = np.zeros(len(data_np), dtype=np.float64)

        lambda_value = 0.5
        dr_scores = np.clip(
            lambda_value * reconstruction_component + (1.0 - lambda_value) * discrimination_component,
            0.0, 1.0,
        )
        dr_scores = np.nan_to_num(dr_scores, nan=0.0, posinf=1.0, neginf=0.0)

        results = []
        for i in range(data_np.shape[0]):
            is_anom = bool(predictions[i])
            results.append({
                "sample_id": i,
                "is_anomaly": is_anom,
                "model_is_anomaly": is_anom,
                "dr_score": float(dr_scores[i]),                 
                "if_score": float(anomaly_score[i]),               
                "anomaly_score": float(anomaly_score[i]),            
                "reconstruction_error": float(mse_error[i]),
                "mean_reconstruction_error": float(mse_error[i]),
                "scaled_reconstruction_error": float(scaled_error[i, 0]),
                "reconstruction_component": float(reconstruction_component[i]),
                "discrimination_component": float(discrimination_component[i]),
                "validity_score": float(validity_score[i]),
                "lambda": float(lambda_value),
                "model_threshold": float(self.threshold),
            })
        return results

    def predict_single(self, raw_feature_list):
        raw_array = np.asarray(raw_feature_list, dtype=np.float32)
        if raw_array.ndim != 1:
            raise ValueError(f"predict_single() expects a single feature vector, got shape {raw_array.shape}")
        if raw_array.shape[0] != self.features_count:
            raise ValueError(f"predict_single() expected {self.features_count} features, got {raw_array.shape[0]}")
        return self.predict(raw_array.reshape(1, -1))[0]


if __name__ == "__main__":
    print("=" * 70)
    print("CYBERSENTRY INFERENCE PIPELINE TEST (corrected scoring)")
    print("=" * 70)
    pipeline = CyberSentryInferencePipeline()