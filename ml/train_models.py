import argparse
import json
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from core.config import DATA_DIR, MODELS_DIR
from ml.evaluator import evaluate_anomaly_detector, evaluate_classifier
from ml.preprocessing import (
    FEATURE_COLUMNS,
    encode_features,
    fit_and_save_scaler,
    map_risk_labels,
    transform_with_scaler,
)


def _generate_synthetic_dataset(n_samples: int = 4000, seed: int = 42) -> tuple[pd.DataFrame, pd.Series]:
    """Generate a small synthetic dataset for pipeline verification when UNSW-NB15 is not yet present."""
    rng = np.random.default_rng(seed)
    classes = rng.choice([0, 1, 2, 3], size=n_samples, p=[0.55, 0.20, 0.15, 0.10])
    rows = []
    for c in classes:
        scale = 1.0 + c * 1.5
        dur = rng.exponential(0.5 * scale)
        spkts = int(rng.poisson(10 * scale) + 1)
        dpkts = int(rng.poisson(8 * scale))
        sbytes = spkts * int(rng.integers(60, 400 * (c + 1)))
        dbytes = dpkts * int(rng.integers(60, 300 * (c + 1)))
        safe_dur = max(dur, 1e-4)
        rows.append(
            {
                "dur": dur,
                "spkts": spkts,
                "dpkts": dpkts,
                "sbytes": sbytes,
                "dbytes": dbytes,
                "rate": (spkts + dpkts) / safe_dur,
                "sload": (sbytes * 8) / safe_dur,
                "dload": (dbytes * 8) / safe_dur,
                "smean": sbytes / spkts,
                "dmean": dbytes / max(dpkts, 1),
                "proto": rng.choice(["tcp", "udp", "icmp"], p=[0.7, 0.2, 0.1]),
            }
        )
    return pd.DataFrame(rows), pd.Series(classes, name="risk_class")


def train_all(use_synthetic: bool = False) -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    train_csv = DATA_DIR / "raw" / "UNSW_NB15_training-set.csv"
    test_csv = DATA_DIR / "raw" / "UNSW_NB15_testing-set.csv"

    if use_synthetic or not (train_csv.exists() and test_csv.exists()):
        print("[INFO] Using synthetic dataset (place UNSW-NB15 CSVs in data/raw/ for thesis training).")
        raw_train, y_train = _generate_synthetic_dataset(4000, seed=42)
        raw_test, y_test = _generate_synthetic_dataset(1000, seed=99)
    else:
        print("[INFO] Loading UNSW-NB15 training and testing splits...")
        raw_train = pd.read_csv(train_csv)
        raw_test = pd.read_csv(test_csv)
        y_train = map_risk_labels(raw_train)
        y_test = map_risk_labels(raw_test)

    X_train_df = encode_features(raw_train)
    X_test_df = encode_features(raw_test)

    X_train, _ = fit_and_save_scaler(X_train_df)
    X_test = transform_with_scaler(X_test_df)

    metrics_report = {"feature_columns": FEATURE_COLUMNS}

    # 1. Baseline: Random Forest Classifier
    print("[1/3] Training Random Forest Classifier...")
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    rf_train_time = round(time.perf_counter() - t0, 2)
    joblib.dump(rf, MODELS_DIR / "rf_model.joblib")
    metrics_report["random_forest"] = evaluate_classifier(rf, X_test, y_test, rf_train_time)

    # 2. Extended: XGBoost Classifier
    print("[2/3] Training XGBoost Classifier...")
    t0 = time.perf_counter()
    sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)
    xgb = XGBClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.1,
        objective="multi:softprob",
        num_class=4,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb.fit(X_train, y_train, sample_weight=sample_weights)
    xgb_train_time = round(time.perf_counter() - t0, 2)
    joblib.dump(xgb, MODELS_DIR / "xgb_model.joblib")
    metrics_report["xgboost"] = evaluate_classifier(xgb, X_test, y_test, xgb_train_time)

    # 3. Unsupervised: Isolation Forest (trained ONLY on Normal / Low-risk traffic)
    print("[3/3] Training Isolation Forest on Normal traffic...")
    X_normal = X_train[y_train.values == 0]
    iso = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_normal)
    joblib.dump(iso, MODELS_DIR / "iso_forest.joblib")
    y_test_binary = (y_test.values > 0).astype(int)  # 1 = attack/anomaly, 0 = normal
    metrics_report["isolation_forest"] = evaluate_anomaly_detector(iso, X_test, y_test_binary)

    # Save metrics for Streamlit Evaluation Page & Thesis tables
    with open(MODELS_DIR / "eval_metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics_report, f, indent=2)

    print("[DONE] Models and evaluation metrics saved to models/.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train AI-NetSec ML models.")
    parser.add_argument("--synthetic", action="store_true", help="Train on synthetic data for quick testing.")
    args = parser.parse_args()
    train_all(use_synthetic=args.synthetic)