import sys
from pathlib import Path

# Ensure project root is on sys.path when launched via `streamlit run app/main.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

st.set_page_config(
    page_title="AI-NetSec Auditor",
    page_icon="🛡️",
    layout="wide",
)

# Initialize shared session state keys
defaults = {
    "auth_confirmed": False,
    "auth_token": None,
    "operator_name": "",
    "target_cidr": "",
    "scan_services": [],
    "rule_findings_df": None,
    "traffic_df": None,
    "prioritised_df": None,
}
for k, v in defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v

st.title("AI-Driven Network Security Auditing System")
st.caption("M.Tech Project — Hybrid Rule-Based Auditing, ML Risk Classification & Anomaly Detection")

st.markdown(
    """
Use the sidebar to step through the auditing pipeline:
1. **Scope & Authorisation:** Confirm written permission and lock an RFC 1918 / loopback target.
2. **Network Audit:** Run a safe, rate-limited Nmap service scan and rule-based audit.
3. **Traffic Analysis:** Upload a lab `.pcap` file to extract flows, detect anomalies (Isolation Forest), and classify risk (Random Forest / XGBoost).
4. **Risk Dashboard:** Review the hybrid composite risk scores and prioritised remediation queue.
5. **Audit Reports:** Export executive PDF and CSV reports.
6. **Model Evaluation:** Inspect thesis metrics (Macro-F1, ROC-AUC, Confusion Matrices, Feature Importance).
"""
)

status_col1, status_col2, status_col3 = st.columns(3)
status_col1.metric("Scope Authorised", "Yes" if st.session_state["auth_confirmed"] else "No")
status_col2.metric("Target", st.session_state["target_cidr"] or "Not Set")
status_col3.metric(
    "Findings Ready",
    len(st.session_state["prioritised_df"]) if st.session_state["prioritised_df"] is not None else 0,
)