import json
import time
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from core.config import MODELS_DIR


def evaluate_classifier(model, X_test: np.ndarray, y_test, train_time_sec: float) -> dict:
    """Compute multi-class classification metrics and inference latency."""
    t0 = time.perf_counter()
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)
    infer_ms_per_1k = ((time.perf_counter() - t0) / max(len(X_test), 1)) * 1000.0 * 1000.0

    roc_auc = float(roc_auc_score(y_test, y_prob, multi_class="ovr", average="macro"))

    return {
        "precision_macro": round(float(precision_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "roc_auc_ovr_macro": round(roc_auc, 4),
        "train_time_sec": train_time_sec,
        "inference_ms_per_1k_flows": round(infer_ms_per_1k, 2),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "feature_importances": (
            np.round(model.feature_importances_, 4).tolist()
            if hasattr(model, "feature_importances_")
            else []
        ),
    }


def evaluate_anomaly_detector(iso_model, X_test: np.ndarray, y_test_binary: np.ndarray) -> dict:
    """Compute Detection Rate (TPR), False Positive Rate (FPR), and PR-AUC."""
    preds = iso_model.predict(X_test)
    y_pred_binary = (preds == -1).astype(int)
    anomaly_scores = -iso_model.decision_function(X_test)

    tn, fp, fn, tp = confusion_matrix(y_test_binary, y_pred_binary, labels=[0, 1]).ravel()
    detection_rate = tp / max(tp + fn, 1)
    fpr = fp / max(fp + tn, 1)
    pr_auc = float(average_precision_score(y_test_binary, anomaly_scores))

    return {
        "detection_rate_tpr": round(float(detection_rate), 4),
        "false_positive_rate": round(float(fpr), 4),
        "pr_auc": round(pr_auc, 4),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def load_saved_metrics() -> dict:
    """Load precomputed evaluation metrics for display in the Streamlit UI."""
    metrics_file = MODELS_DIR / "eval_metrics.json"
    if not metrics_file.exists():
        return {}
    with open(metrics_file, "r", encoding="utf-8") as f:
        return json.load(f) 