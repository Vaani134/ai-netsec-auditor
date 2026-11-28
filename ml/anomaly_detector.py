import joblib
import numpy as np
import pandas as pd
from core.config import MODELS_DIR
from ml.preprocessing import encode_features, transform_with_scaler


def predict_anomalies(flow_df: pd.DataFrame, model_path=None) -> pd.DataFrame:
    """Score network flows using the trained Isolation Forest anomaly detector."""
    if flow_df.empty:
        return flow_df.copy()

    model_file = model_path or (MODELS_DIR / "iso_forest.joblib")
    if not model_file.exists():
        raise FileNotFoundError(f"Isolation Forest not found at {model_file}. Run 'python -m ml.train_models' first.")

    iso = joblib.load(model_file)
    X_encoded = encode_features(flow_df)
    X_scaled = transform_with_scaler(X_encoded)

    raw_preds = iso.predict(X_scaled)  # -1 = anomaly, 1 = normal
    # decision_function: higher = more normal; invert so higher = more anomalous
    raw_scores = -iso.decision_function(X_scaled)
    min_s, max_s = raw_scores.min(), raw_scores.max()
    norm_scores = (raw_scores - min_s) / (max_s - min_s + 1e-9)

    result = flow_df.copy()
    result["anomaly_flag"] = raw_preds
    result["is_anomaly"] = (raw_preds == -1).astype(int)
    result["anomaly_score"] = np.round(norm_scores, 4)
    return result