import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st
from core.scope_guard import log_authorised_scan, validate_target_scope

st.title("1. Scope & Authorisation Gate")
st.info("Scanning is strictly restricted to RFC 1918 private networks or loopback (`127.0.0.1`) with confirmed authorisation.")

with st.form("auth_form"):
    operator = st.text_input("Operator Name", value=st.session_state.get("operator_name", ""))
    target = st.text_input("Target IP or CIDR (e.g., 127.0.0.1 or 192.168.1.0/24)", value=st.session_state.get("target_cidr", "127.0.0.1"))
    reason = st.text_input("Audit Purpose / Lab Reference", value="M.Tech Lab Security Audit")
    confirmed = st.checkbox("I confirm I have explicit written authorisation to audit this target range.")
    submitted = st.form_submit_button("Validate & Lock Scope")

if submitted:
    if not confirmed:
        st.error("You must confirm written authorisation before proceeding.")
    elif not operator.strip():
        st.error("Please enter the operator name for the audit trail.")
    else:
        is_valid, result = validate_target_scope(target)
        if not is_valid:
            st.error(f"Scope Rejected: {result}")
        else:
            token = log_authorised_scan(operator, target, reason)
            st.session_state["auth_confirmed"] = True
            st.session_state["auth_token"] = token
            st.session_state["operator_name"] = operator.strip()
            st.session_state["target_cidr"] = result
            st.success(f"Scope locked for `{result}`. Authorisation logged (Token: `{token[:8]}...`).")