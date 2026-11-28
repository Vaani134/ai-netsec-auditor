import joblib
import numpy as np
import pandas as pd
from core.config import MODELS_DIR, RISK_CLASS_SCORES
from ml.preprocessing import RISK_LABELS, encode_features, transform_with_scaler


def predict_risk_classes(flow_df: pd.DataFrame, model_type: str = "rf") -> pd.DataFrame:
    """Predict risk class and expected risk score (0-100) for each network flow."""
    if flow_df.empty:
        return flow_df.copy()

    model_file = MODELS_DIR / ("rf_model.joblib" if model_type == "rf" else "xgb_model.joblib")
    if not model_file.exists():
        raise FileNotFoundError(f"Model not found at {model_file}. Run 'python -m ml.train_models' first.")

    model = joblib.load(model_file)
    X_encoded = encode_features(flow_df)
    X_scaled = transform_with_scaler(X_encoded)

    preds = model.predict(X_scaled)
    probs = model.predict_proba(X_scaled)

    # Expected risk score: sum(P(class_i) * score_i)
    class_weights = np.array([RISK_CLASS_SCORES[int(c)] for c in model.classes_])
    expected_scores = probs @ class_weights

    result = flow_df.copy()
    result["predicted_risk_class"] = preds.astype(int)
    result["predicted_risk_label"] = [RISK_LABELS.get(int(c), "Unknown") for c in preds]
    result["ml_risk_score"] = np.round(expected_scores, 2)
    return result