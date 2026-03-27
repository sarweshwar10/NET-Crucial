import streamlit as st
import plotly.express as px
import pandas as pd
import newSL as main_app
import time
from datetime import datetime, timezone

# Page Configuration
st.set_page_config(
    page_title="PCAP IOC Visual Intelligence Dashboard",
    layout="wide"
)
st.markdown("""
<style>
html, body, [class*="css"] {
    font-family: 'Inter', 'Helvetica Neue', sans-serif;
    font-size: 16px !important;
    color: #111111 !important;
}
h1, h2, h3, h4, h5, h6 {
    font-weight: 700 !important;
    color: #0A0A0A !important;
}
div.stButton > button:first-child {
    background-color: #0048ff;
    color: white;
    font-weight: 600;
    border-radius: 6px;
    height: 3em;
    width: 240px;
    font-size: 16px;
}
div.stButton > button:hover {
    background-color: #0037c7;
    color: white;
}
</style>
""", unsafe_allow_html=True)

# Header
def banner(title, subtitle):
    st.markdown(
        f"""
        <div style="
            background:linear-gradient(90deg,#007BFF,#00BFFF);
            padding:1.4rem;border-radius:12px;
            text-align:center;color:white;">
            <h2 style="font-size:28px; margin-bottom:0;">{title}</h2>
            <p style='font-size:18px; margin-top:6px;'>{subtitle}</p>
        </div>
        """, unsafe_allow_html=True
    )
banner(
    "PCAP IOC Reputation Analyzer",
    "Transforming packet captures into actionable threat intelligence."
)
tabs = st.tabs(["Dashboard", "AI Summary"])

# Dashboard
with tabs[0]:
    st.subheader("Upload a PCAP file for analysis")
    uploaded = st.file_uploader("Select a .pcap capture file", type=["pcap"], key="uploader_static")
    if uploaded:
        if st.button("Start Analysis"):
            st.markdown("### PCAP Analysis — Inspecting Indicators of Compromise (IOCs)")
            progress_bar = st.progress(0)
            status_box = st.empty()
            parsed, err = main_app.parse_pcap(uploaded.getvalue())
            if err:
                st.error(err)
                st.stop()
            ips = list(parsed["ips"].keys())[:50]
            if not ips:
                st.warning("No public IPs found in this capture.")
                st.stop()
            results = []
            total_ips = len(ips)
            start_time = time.time()
            CRITICAL_ABUSE_CATEGORIES = {
                4, 7, 15, 16, 18, 20, 21, 22, 23
            }
            for i, ip_ in enumerate(ips, start=1):
                abuse = main_app.get_abuseipdb_report(ip_)
                otx = main_app.get_otx_report(ip_)
                abuse_score = abuse.get("data", {}).get("abuseConfidenceScore", 0) if "error" not in abuse else 0
                reports_count = abuse.get("data", {}).get("totalReports", 0) if "error" not in abuse else 0
                otx_pulses = otx.get("pulse_count", 0)
                days_since_report = 999
                last_report_str = abuse.get("data", {}).get("lastReportedAt")
                if last_report_str:
                    try:
                        last_report_dt = datetime.fromisoformat(last_report_str)
                        time_delta = datetime.now(timezone.utc) - last_report_dt
                        days_since_report = time_delta.days
                        if days_since_report < 0:
                            days_since_report = 0
                    except (ValueError, TypeError):
                        days_since_report = 999
                is_critical = False
                abuse_reports_list = abuse.get("data", {}).get("reports", [])
                if abuse_reports_list:
                    for report in abuse_reports_list:
                        categories = report.get("categories", [])
                        for cat_id in categories:
                            if cat_id in CRITICAL_ABUSE_CATEGORIES:
                                is_critical = True
                                break
                        if is_critical:
                            break
                critical_tag_str = "Yes" if is_critical else "No"
                ts_val, ts_level = main_app.compute_net_crucial_score(
                    ip_,
                    abuse_score,
                    otx_pulses,
                    last_report_days=days_since_report,
                    is_critical_tag=is_critical
                )
                results.append({
                    "IP Address": ip_,
                    "NET-CRuCIAL Score": ts_val,
                    "NET-CRuCIAL Level": ts_level,
                    "Abuse Score": abuse_score,
                    "OTX Pulses": otx_pulses,
                    "Total Reports": reports_count,
                    "Critical Tag": critical_tag_str,
                    "Days Since Last Report": days_since_report
                })
                progress_bar.progress(i / total_ips)
                elapsed = time.time() - start_time
                avg_time = elapsed / i
                remaining = avg_time * (total_ips - i)
                status_box.info(f"Analyzed {i}/{total_ips} IOCs — Elapsed: {elapsed:0.1f}s | Remaining: {remaining:0.1f}s")
            progress_bar.empty()
            status_box.empty()
            st.success("Analysis complete. Review the summarized findings below.")
            df = pd.DataFrame(results)
            st.dataframe(df, use_container_width=True)
            
            # Final Visualization (Pie + Bar chart)
            st.markdown("---")
            st.subheader("Threat Intelligence Visualization")
            col1, col2 = st.columns(2)
            
            # Pie Chart
            with col1:
                pie_counts = df["NET-CRuCIAL Level"].value_counts().reset_index()
                pie_counts.columns = ["Level", "Count"]
                pie_fig = px.pie(
                    pie_counts,
                    names="Level",
                    values="Count",
                    color="Level",
                    color_discrete_map={
                        "CRITICAL": "red",
                        "HIGH": "orange",
                        "MEDIUM": "gold",
                        "LOW/BENIGN": "green"
                    },
                    title="Threat Level Distribution"
                )
                st.plotly_chart(pie_fig, use_container_width=True)
            
            # Bar Chart
            with col2:
                df_top = df.sort_values("NET-CRuCIAL Score", ascending=False).head(10)
                bar_fig = px.bar(
                    df_top,
                    x="IP Address",
                    y="NET-CRuCIAL Score",
                    color="NET-CRuCIAL Level",
                    color_discrete_map={
                        "CRITICAL": "red",
                        "HIGH": "orange",
                        "MEDIUM": "gold",
                        "LOW/BENIGN": "green"
                    },
                    title="Top Risky IPs"
                )
                bar_fig.update_traces(textposition="outside")
                st.plotly_chart(bar_fig, use_container_width=True)
            
            # Save Results to session
            st.session_state["df_results"] = df
            st.session_state["parsed_data"] = parsed
            
            # Download Button
            st.download_button(
                "Download Results (CSV)",
                df.to_csv(index=False).encode("utf-8"),
                "ioc_results.csv",
                "text/csv"
            )

# AI Summary Tab            
with tabs[1]:
    st.subheader("AI-Generated Executive Summary")
    if "df_results" in st.session_state:
        st.markdown("Generating a concise threat summary...")
        with st.spinner("Processing..."):
            summary = main_app.generate_llm_summary(
                st.session_state["parsed_data"], st.session_state["df_results"]
            )
            st.markdown(summary)
    else:
        st.info("Run an analysis first to generate the AI summary.")