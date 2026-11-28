import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import plotly.express as px
import streamlit as st
from core.risk_scorer import prioritise_findings

st.title("4. Hybrid Risk Assessment & Prioritisation Dashboard")

rule_df = st.session_state.get("rule_findings_df")
traffic_df = st.session_state.get("traffic_df")

if rule_df is None or rule_df.empty:
    st.warning("No network audit findings available yet. Run Page 2 (Network Audit) first.")
    st.stop()

prioritised_df = prioritise_findings(rule_df, traffic_df)
st.session_state["prioritised_df"] = prioritised_df

# KPI Row
c1, c2, c3, c4 = st.columns(4)
c1.metric("Audited Hosts", prioritised_df["ip"].nunique())
c2.metric("Total Findings", len(prioritised_df))
c3.metric("Critical / High", int(prioritised_df["priority"].isin(["Critical", "High"]).sum()))
c4.metric("Max Composite Risk", f"{prioritised_df['composite_risk_score'].max():.1f}")

col_left, col_right = st.columns(2)
with col_left:
    fig_pie = px.pie(prioritised_df, names="priority", title="Findings by Priority Level")
    st.plotly_chart(fig_pie, use_container_width=True)
with col_right:
    fig_bar = px.bar(
        prioritised_df.head(10),
        x="finding",
        y="composite_risk_score",
        color="priority",
        title="Top 10 Prioritised Findings",
    )
    st.plotly_chart(fig_bar, use_container_width=True)

st.subheader("Prioritised Remediation Queue")
display_cols = ["priority", "composite_risk_score", "ip", "port", "service", "finding", "rule_score", "ml_risk_score", "anomaly_rate"]
st.dataframe(prioritised_df[display_cols], use_container_width=True)

for _, row in prioritised_df.head(10).iterrows():
    with st.expander(f"[{row['priority']}] {row['finding']} — {row['ip']}:{row['port']} (Score: {row['composite_risk_score']})"):
        st.write(f"**Rule ID:** {row['rule_id']}")
        st.write(f"**Remediation:** {row['remediation']}")