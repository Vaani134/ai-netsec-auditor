import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from core.config import MODELS_DIR

NUMERIC_FEATURES = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sload",
    "dload",
    "smean",
    "dmean",
]

PROTO_CATEGORIES = ["tcp", "udp", "icmp", "other"]
FEATURE_COLUMNS = NUMERIC_FEATURES + [f"proto_{p}" for p in PROTO_CATEGORIES]

ATTACK_TO_RISK_CLASS = {
    "Normal": 0,          # Low
    "Reconnaissance": 1,  # Medium
    "Analysis": 1,        # Medium
    "Fuzzers": 1,         # Medium
    "DoS": 2,             # High
    "Generic": 2,         # High
    "Worms": 2,           # High
    "Exploits": 3,        # Critical
    "Backdoor": 3,        # Critical
    "Shellcode": 3,       # Critical
}

RISK_LABELS = {0: "Low", 1: "Medium", 2: "High", 3: "Critical"}


def encode_features(df: pd.DataFrame) -> pd.DataFrame:
    """Align raw UNSW-NB15 or Scapy flow DataFrame to the exact 14-column ML schema."""
    out = pd.DataFrame(index=df.index)

    for col in NUMERIC_FEATURES:
        series = pd.to_numeric(df.get(col, 0.0), errors="coerce")
        series = series.replace([np.inf, -np.inf], np.nan).fillna(0.0)
        out[col] = series.clip(lower=0.0)

    proto_series = df.get("proto", pd.Series(["other"] * len(df), index=df.index))
    proto_clean = proto_series.astype(str).str.lower().str.strip()
    proto_clean = proto_clean.where(proto_clean.isin(["tcp", "udp", "icmp"]), "other")

    for p in PROTO_CATEGORIES:
        out[f"proto_{p}"] = (proto_clean == p).astype(int)

    return out[FEATURE_COLUMNS]


def map_risk_labels(df: pd.DataFrame) -> pd.Series:
    """Map UNSW-NB15 attack_cat column to 4 operational risk classes (0-3)."""
    if "attack_cat" not in df.columns:
        raise ValueError("Dataset must contain 'attack_cat' column.")
    cleaned = df["attack_cat"].astype(str).str.strip()
    return cleaned.map(ATTACK_TO_RISK_CLASS).fillna(1).astype(int)


def fit_and_save_scaler(X_train: pd.DataFrame, scaler_path=None) -> tuple[np.ndarray, StandardScaler]:
    """Fit StandardScaler on training features and save artifact."""
    scaler_path = scaler_path or (MODELS_DIR / "scaler.joblib")
    scaler_path.parent.mkdir(parents=True, exist_ok=True)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_train)
    joblib.dump(scaler, scaler_path)
    return X_scaled, scaler


def transform_with_scaler(X: pd.DataFrame, scaler_path=None) -> np.ndarray:
    """Load saved StandardScaler and transform inference/test features."""
    scaler_path = scaler_path or (MODELS_DIR / "scaler.joblib")
    scaler: StandardScaler = joblib.load(scaler_path)
    return scaler.transform(X[FEATURE_COLUMNS])