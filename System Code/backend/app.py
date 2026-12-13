import os
import numpy as np
from inference_pipeline import CyberSentryInferencePipeline

# Resolve System Code/model relative to this file, not the current working directory
MODEL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "model"))

# Initialize unified inference engine (loads models, scalers, and configs internally)
pipeline = CyberSentryInferencePipeline(model_dir=MODEL_DIR)

def predict_anomaly(raw_input_features: list):
    """
    Delegates inference to the unified CyberSentryInferencePipeline.
    Expects a list/array of pipeline.features_count raw flow features,
    ordered as pipeline.feature_names (both read from model/config.json).
    """
    result = pipeline.predict_single(raw_input_features)
    
    return {
        "if_score": result["anomaly_score"],
        "validity_score": result["validity_score"],
        "reconstruction_error": result["reconstruction_error"],
        "threshold": pipeline.threshold,
        "is_anomaly": result["is_anomaly"],
        "status": "ANOMALY DETECTED" if result["is_anomaly"] else "NORMAL"
    }

if __name__ == "__main__":
    # Test with a dummy all-zero sample vector sized to the loaded model
    sample_data = [0.0] * pipeline.features_count
    result = predict_anomaly(sample_data)
    print("Inference Result:", result)