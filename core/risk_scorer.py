import pandas as pd
from core.config import WEIGHT_ANOMALY, WEIGHT_ML_RISK, WEIGHT_RULE


def calculate_composite_score(
    rule_score: float,
    ml_risk_score: float | None = None,
    anomaly_rate: float | None = None,
) -> float:
    """Combine deterministic rule score with ML risk score and anomaly rate."""
    if ml_risk_score is None or anomaly_rate is None:
        return round(float(rule_score), 2)

    score = (
        WEIGHT_RULE * float(rule_score)
        + WEIGHT_ML_RISK * float(ml_risk_score)
        + WEIGHT_ANOMALY * (100.0 * float(anomaly_rate))
    )
    return round(min(max(score, 0.0), 100.0), 2)


def score_to_priority(score: float) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def prioritise_findings(
    rule_df: pd.DataFrame,
    traffic_df: pd.DataFrame | None = None,
) -> pd.DataFrame:
    """Merge rule-based findings with per-host ML traffic scores and rank them."""
    if rule_df.empty:
        return rule_df.copy()

    df = rule_df.copy()

    if traffic_df is not None and not traffic_df.empty and "src_ip" in traffic_df.columns:
        host_stats = (
            traffic_df.groupby("src_ip")
            .agg(
                ml_risk_score=("ml_risk_score", "mean"),
                anomaly_rate=("is_anomaly", "mean"),
            )
            .reset_index()
            .rename(columns={"src_ip": "ip"})
        )
        df = df.merge(host_stats, on="ip", how="left")
    else:
        df["ml_risk_score"] = None
        df["anomaly_rate"] = None

    df["composite_risk_score"] = df.apply(
        lambda row: calculate_composite_score(
            row["rule_score"],
            None if pd.isna(row["ml_risk_score"]) else row["ml_risk_score"],
            None if pd.isna(row["anomaly_rate"]) else row["anomaly_rate"],
        ),
        axis=1,
    )
    df["priority"] = df["composite_risk_score"].apply(score_to_priority)
    return df.sort_values(by="composite_risk_score", ascending=False).reset_index(drop=True)