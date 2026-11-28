import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pandas as pd
import streamlit as st
from core.rule_auditor import evaluate_services
from core.scanner import parse_nmap_results, run_service_scan

st.title("2. Authorised Network Discovery & Rule Audit")

if not st.session_state.get("auth_confirmed", False):
    st.error("Authorisation required. Complete Page 1 (Scope & Authorisation) before scanning.")
    st.stop()

target = st.session_state["target_cidr"]
st.write(f"**Authorised Target:** `{target}` | **Operator:** `{st.session_state['operator_name']}`")

port_preset = st.selectbox(
    "Port Range Preset",
    options=["21,22,23,80,443,445,3306,3389,8080", "1-1024"],
    index=0,
)

if st.button("Run Authorised Service Scan", type="primary"):
    with st.spinner(f"Running safe Nmap scan (-sT -sV -T3) against {target}..."):
        try:
            raw_scan = run_service_scan(
                target=target,
                auth_token=st.session_state["auth_token"],
                ports=port_preset,
            )
            services = parse_nmap_results(raw_scan)
            findings = evaluate_services(services)
            st.session_state["scan_services"] = services
            st.session_state["rule_findings_df"] = pd.DataFrame(findings)
            st.success(f"Scan complete. Discovered {len(services)} open service(s) and {len(findings)} rule finding(s).")
        except Exception as exc:
            st.error(f"Scan failed: {exc}")

if st.session_state.get("rule_findings_df") is not None:
    df = st.session_state["rule_findings_df"]
    st.subheader("Rule-Based Audit Findings")
    if df.empty:
        st.info("No open ports discovered in the selected range.")
    else:
        st.dataframe(
            df[["ip", "port", "protocol", "service", "banner", "rule_id", "finding", "severity", "rule_score"]],
            use_container_width=True,
        )