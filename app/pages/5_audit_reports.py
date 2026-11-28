import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st
from core.report_generator import generate_pdf_report

st.title("5. Automated Audit Reports")

prioritised_df = st.session_state.get("prioritised_df")
if prioritised_df is None or prioritised_df.empty:
    st.warning("Generate prioritised findings on Page 4 (Risk Dashboard) before exporting reports.")
    st.stop()

title = st.text_input("Report Title", value="M.Tech Network Security Audit Report")
notes = st.text_area("Administrator Notes", value="Generated via AI-Driven Network Security Auditing System.")

if st.button("Generate PDF Report", type="primary"):
    metadata = {
        "title": title,
        "operator": st.session_state.get("operator_name", "Admin"),
        "target": st.session_state.get("target_cidr", "N/A"),
        "notes": notes,
    }
    pdf_path = generate_pdf_report(metadata, prioritised_df)
    st.success(f"Report saved to `{pdf_path}`.")

    with open(pdf_path, "rb") as f:
        st.download_button(
            label="Download PDF Report",
            data=f.read(),
            file_name=pdf_path.name,
            mime="application/pdf",
        )

csv_bytes = prioritised_df.to_csv(index=False).encode("utf-8")
st.download_button(
    label="Download Findings as CSV",
    data=csv_bytes,
    file_name="prioritised_findings.csv",
    mime="text/csv",
)