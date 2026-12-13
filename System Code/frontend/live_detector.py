import json
import joblib
import numpy as np
import tensorflow as tf
from keras.models import load_model 
import os
from inference_pipeline import CyberSentryInferencePipeline

class MADGANLiveDetector:
    def __init__(self, model_dir=None):
        if model_dir is None:
            # Dynamically resolve absolute path to System Code/model
            BASE_DIR = os.path.dirname(os.path.abspath(__file__))
            possible_model = os.path.abspath(os.path.join(BASE_DIR, "..", "model"))
            if os.path.exists(possible_model):
                self.model_dir = possible_model
            else:
                self.model_dir = os.path.abspath(os.path.join(BASE_DIR, "model"))
        else:
            self.model_dir = os.path.abspath(model_dir)

        # Initialize core inference pipeline
        self.pipeline = CyberSentryInferencePipeline(model_dir=self.model_dir)

    def predict_single(self, raw_features):
        return self.pipeline.predict_single(raw_features)

    def predict_batch(self, raw_features_list):
        return self.pipeline.predict(raw_features_list)

# ==========================================
# Live Detection Stream Example
# ==========================================
if __name__ == "__main__":
    detector = MADGANLiveDetector()

    sample_live_packet = [0.0] * detector.pipeline.features_count

    result = detector.predict_single(sample_live_packet)

    print("\n--- MAD-GAN Live Detection Result ---")
    print(f"Status:             {'ANOMALY' if result['is_anomaly'] else 'NORMAL'}")
    print(f"DR-Score:           {result['dr_score']:.4f}")
    print(f"IF Score:           {result['if_score']:.6f}")
    print(f"Reconstruction:     {result['reconstruction_error']:.6f}")
    print(f"Model Threshold:    {result['model_threshold']:.6f}")