import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pandas as pd
import plotly.express as px
import streamlit as st
from ml.evaluator import load_saved_metrics

st.title("6. ML Model Evaluation (Thesis Metrics)")

metrics = load_saved_metrics()
if not metrics:
    st.warning("No evaluation metrics found. Run `python -m ml.train_models` first.")
    st.stop()

rf = metrics.get("random_forest", {})
xgb = metrics.get("xgboost", {})
iso = metrics.get("isolation_forest", {})
features = metrics.get("feature_columns", [])

st.subheader("Supervised Risk Classifiers: Random Forest vs. XGBoost")
comp_df = pd.DataFrame(
    [
        {"Model": "Random Forest (Baseline)", **{k: rf.get(k) for k in ("precision_macro", "recall_macro", "f1_macro", "f1_weighted", "roc_auc_ovr_macro", "train_time_sec", "inference_ms_per_1k_flows")}},
        {"Model": "XGBoost (Extended)", **{k: xgb.get(k) for k in ("precision_macro", "recall_macro", "f1_macro", "f1_weighted", "roc_auc_ovr_macro", "train_time_sec", "inference_ms_per_1k_flows")}},
    ]
)
st.dataframe(comp_df, use_container_width=True)

tab1, tab2, tab3 = st.tabs(["Confusion Matrices", "Feature Importance", "Isolation Forest"])

labels = ["Low", "Medium", "High", "Critical"]
with tab1:
    c1, c2 = st.columns(2)
    with c1:
        fig_rf = px.imshow(rf.get("confusion_matrix", []), x=labels, y=labels, text_auto=True, title="Random Forest Confusion Matrix")
        st.plotly_chart(fig_rf, use_container_width=True)
    with c2:
        fig_xgb = px.imshow(xgb.get("confusion_matrix", []), x=labels, y=labels, text_auto=True, title="XGBoost Confusion Matrix")
        st.plotly_chart(fig_xgb, use_container_width=True)

with tab2:
    if features and rf.get("feature_importances"):
        fi_df = pd.DataFrame({"Feature": features, "RF Importance": rf["feature_importances"]}).sort_values("RF Importance", ascending=True)
        fig_fi = px.bar(fi_df, x="RF Importance", y="Feature", orientation="h", title="Random Forest Feature Importance")
        st.plotly_chart(fig_fi, use_container_width=True)

with tab3:
    i1, i2, i3 = st.columns(3)
    i1.metric("Detection Rate (TPR)", f"{iso.get('detection_rate_tpr', 0) * 100:.2f}%")
    i2.metric("False Positive Rate (FPR)", f"{iso.get('false_positive_rate', 0) * 100:.2f}%")
    i3.metric("PR-AUC", f"{iso.get('pr_auc', 0):.4f}")