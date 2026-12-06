
import streamlit as st
import requests
import os

API_URL = os.getenv(
    "API_URL",
    "http://127.0.0.1:8000"
).rstrip("/")

st.set_page_config(
    page_title="Trace X",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 Trace X")
st.subheader("AI-Powered Log Forensics and Anomaly Detection")

st.write("Upload a log file to begin forensic analysis.")

uploaded_file = st.file_uploader(
    "Upload a log file",
    type=["log", "txt"]
)

if uploaded_file is not None:
    if st.button("Upload and Analyze Logs"):
        with st.spinner("Uploading log file..."):
            upload_response = requests.post(
                f"{API_URL}/upload-logs",
                files={
                    "file": (
                        uploaded_file.name,
                        uploaded_file.getvalue()
                    )
                }
            )

        if upload_response.status_code == 200:
            st.success("Log file uploaded successfully!")

            parse_response = requests.post(
                f"{API_URL}/parse-logs"
            )

            if parse_response.status_code == 200:
                st.success("Logs parsed successfully!")

                timeline_response = requests.get(
                    f"{API_URL}/timeline"
                )

                detection_response = requests.post(
                    f"{API_URL}/detect-anomalies"
                )

                report_response = requests.get(
                    f"{API_URL}/generate-report"
                )

                if (
                    timeline_response.status_code == 200
                    and detection_response.status_code == 200
                    and report_response.status_code == 200
                ):
                    timeline = timeline_response.json()
                    detections = detection_response.json()
                    report = report_response.json()

                    st.header("Investigation Summary")

                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Total Events",
                        report["total_events"]
                    )

                    col2.metric(
                        "Rule-Based Alerts",
                        report["rule_based_alerts"]
                    )

                    col3.metric(
                        "ML Anomalies",
                        report["ml_anomalies"]
                    )

                    st.header("Event Timeline")
                    st.json(timeline)

                    st.header("Rule-Based Detection")
                    st.json(
                        detections["rule_based_alerts"]
                    )

                    st.header("Machine Learning Detection")
                    st.json(
                        detections["ml_anomalies"]
                    )

                    st.header("Evidence Integrity")

                    st.code(
                        report["evidence_sha256"],
                        language="text"
                    )

                    st.success(
                        "SHA-256 evidence fingerprint generated."
                    )

                else:
                    st.error("Some analysis endpoints failed.")

            else:
                st.error("Log parsing failed.")
        else:
            st.error("File upload failed. Check the API server.")
