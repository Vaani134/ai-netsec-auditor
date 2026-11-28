import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import plotly.express as px
import streamlit as st
from core.traffic_extractor import extract_flows_from_pcap
from ml.anomaly_detector import predict_anomalies
from ml.risk_classifier import predict_risk_classes

st.title("3. Traffic Analysis & ML Anomaly Detection")

model_choice = st.radio(
    "Select Risk Classifier Model",
    options=["rf", "xgb"],
    format_func=lambda x: "Random Forest (Baseline)" if x == "rf" else "XGBoost (Extended)",
    horizontal=True,
)

uploaded_pcap = st.file_uploader("Upload a Lab Packet Capture (.pcap / .pcapng)", type=["pcap", "pcapng"])

if uploaded_pcap is not None and st.button("Extract Flows & Run ML Inference", type="primary"):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        tmp.write(uploaded_pcap.read())
        tmp_path = tmp.name

    with st.spinner("Extracting 5-tuple flows and running ML models..."):
        try:
            flows_df = extract_flows_from_pcap(tmp_path)
            if flows_df.empty:
                st.warning("No IP flows could be extracted from this PCAP.")
            else:
                flows_df = predict_anomalies(flows_df)
                flows_df = predict_risk_classes(flows_df, model_type=model_choice)
                st.session_state["traffic_df"] = flows_df
                st.success(f"Analysed {len(flows_df)} bidirectional network flows.")
        except Exception as exc:
            st.error(f"Traffic analysis failed: {exc}")

if st.session_state.get("traffic_df") is not None:
    tdf = st.session_state["traffic_df"]
    c1, c2, c3 = st.columns(3)
    c1.metric("Total Flows", len(tdf))
    c2.metric("Anomalous Flows", int(tdf["is_anomaly"].sum()))
    c3.metric("Mean ML Risk Score", f"{tdf['ml_risk_score'].mean():.1f} / 100")

    fig = px.scatter(
        tdf,
        x="dur",
        y="rate",
        color="predicted_risk_label",
        symbol=tdf["is_anomaly"].map({0: "Normal", 1: "Anomaly"}),
        hover_data=["src_ip", "dst_ip", "proto", "ml_risk_score", "anomaly_score"],
        title="Flow Rate vs. Duration (Coloured by ML Risk Class)",
    )
    st.plotly_chart(fig, use_container_width=True)
    st.dataframe(
        tdf[["src_ip", "dst_ip", "proto", "spkts", "dpkts", "predicted_risk_label", "ml_risk_score", "is_anomaly", "anomaly_score"]],
        use_container_width=True,
    )