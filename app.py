import os
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from dotenv import load_dotenv

from utils.ip_checker import get_local_ip, get_public_ip
from utils.validators import validate_ip, get_ip_type
from utils.risk_assessment import calculate_risk_score
from database.db import init_db, save_investigation, fetch_history, clear_history

# Load environment variables & initialize database
load_dotenv()
init_db()

# ------------------------------------------------------------------
# Page Config & Dark Cybersecurity Theme CSS
# ------------------------------------------------------------------
st.set_page_config(
    page_title="SOC IP Reputation Checker",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
        .stApp {
            background-color: #0b0f19;
            color: #e2e8f0;
        }
        [data-testid="stSidebar"] {
            background-color: #111827;
            border-right: 1px solid #1f2937;
        }
        /* Fix button & download button colors */
        .stButton > button,
        .stDownloadButton > button {
            background-color: #1f2937 !important;
            color: #f8fafc !important;
            border: 1px solid #374151 !important;
            border-radius: 8px;
        }
        .stButton > button:hover,
        .stDownloadButton > button:hover {
            background-color: #374151 !important;
            border-color: #38bdf8 !important;
            color: #ffffff !important;
        }
        /* Keep primary "Analyze IP" button highlighted */
        .stButton > button[kind="primary"] {
            background-color: #0284c7 !important;
            border-color: #0284c7 !important;
            color: #ffffff !important;
        }
        .stButton > button[kind="primary"]:hover {
            background-color: #0369a1 !important;
        }
        .metric-card {
            background-color: #111827;
            border: 1px solid #1f2937;
            border-radius: 10px;
            padding: 16px;
            text-align: center;
        }
        .badge-low {
            background-color: #064e3b; color: #6ee7b7;
            padding: 4px 12px; border-radius: 20px; font-weight: 600;
        }
        .badge-medium {
            background-color: #78350f; color: #fcd34d;
            padding: 4px 12px; border-radius: 20px; font-weight: 600;
        }
        .badge-high {
            background-color: #7f1d1d; color: #fca5a5;
            padding: 4px 12px; border-radius: 20px; font-weight: 600;
        }
        .badge-unknown {
            background-color: #374151; color: #d1d5db;
            padding: 4px 12px; border-radius: 20px; font-weight: 600;
        }
                .stApp {
            background-color: #0b0f19;
            color: #e2e8f0;
        }
        /* Darken Streamlit's top toolbar so icons/buttons match the theme */
        header[data-testid="stHeader"] {
            background-color: #0b0f19 !important;
            border-bottom: 1px solid #1f2937;
        }
        header[data-testid="stHeader"] * {
            color: #e2e8f0 !important;
        }
        /* Prevent main title from clipping under the top bar */
        .block-container {
            padding-top: 3.5rem !important;
        }
        h1, [data-testid="stHeading"] h1 {
            color: #f8fafc !important;
            font-size: 2.2rem !important;
            font-weight: 700 !important;
            line-height: 1.25 !important;
            margin-top: 0.25rem !important;
        }
                /* Force st.metric labels and values to crisp white */
        [data-testid="stMetricLabel"],
        [data-testid="stMetricLabel"] * {
            color: #f8fafc !important;
        }
        [data-testid="stMetricValue"],
        [data-testid="stMetricValue"] * {
            color: #ffffff !important;
        }

    </style>

    """,
    unsafe_allow_html=True,
)


def make_risk_gauge(score):
    """Creates a Plotly gauge chart for the 0-100 risk score."""
    val = score if score is not None else 0
    bar_color = "#22c55e" if val < 25 else "#f59e0b" if val < 60 else "#ef4444"
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=val,
            title={"text": "Combined Risk Score", "font": {"color": "#e2e8f0", "size": 16}},
            number={"font": {"color": "#f8fafc", "size": 36}, "suffix": "/100"},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#94a3b8"},
                "bar": {"color": bar_color},
                "bgcolor": "#1e293b",
                "steps": [
                    {"range": [0, 25], "color": "rgba(34,197,94,0.18)"},
                    {"range": [25, 60], "color": "rgba(245,158,11,0.18)"},
                    {"range": [60, 100], "color": "rgba(239,68,68,0.18)"},
                ],
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="#0b0f19",
        font={"color": "#e2e8f0"},
        height=260,
        margin=dict(l=20, r=20, t=40, b=10),
    )
    return fig


def get_badge_html(classification: str) -> str:
    cls_map = {
        "Low Risk": "badge-low",
        "Medium Risk": "badge-medium",
        "High Risk": "badge-high",
        "Unknown": "badge-unknown",
    }
    css = cls_map.get(classification, "badge-unknown")
    return f'<span class="{css}">{classification}</span>'


# ------------------------------------------------------------------
# Sidebar Controls & Host Network Info
# ------------------------------------------------------------------
with st.sidebar:
    st.title("🛡️ SOC Controls")
    st.caption("Bano Qabil Cybersecurity — Project 3")

    abuse_key_set = bool(os.getenv("ABUSEIPDB_API_KEY", "").strip() not in ("", "your_abuseipdb_api_key_here"))
    vt_key_set = bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip() not in ("", "your_virustotal_api_key_here"))

    demo_mode = st.toggle(
        "Demo Mode (Sample Data)",
        value=not (abuse_key_set and vt_key_set),
        help="Enable to test the dashboard with realistic sample data without API keys.",
    )

    st.markdown("**API Key Status**")
    st.write(f"- AbuseIPDB: {'🟢 Configured' if abuse_key_set else '🟡 Missing'}")
    st.write(f"- VirusTotal: {'🟢 Configured' if vt_key_set else '🟡 Missing'}")

    st.divider()
    st.markdown("**Your Network Info**")
    if st.button("Refresh My IPs", use_container_width=True):
        st.session_state["local_ip"] = get_local_ip()
        st.session_state["public_ip"] = get_public_ip()

    local_ip = st.session_state.setdefault("local_ip", get_local_ip())
    public_ip = st.session_state.setdefault("public_ip", get_public_ip())
    st.code(f"Local : {local_ip}\nPublic: {public_ip}")

    st.divider()
    st.markdown("**Quick Test IPs (Demo)**")
    st.caption("• `8.8.8.8` (Low Risk)\n• `45.155.205.233` (Medium Risk)\n• `185.220.101.1` (High Risk)")


# ------------------------------------------------------------------
# Main Header & Overview Metrics
# ------------------------------------------------------------------
st.title("IP Reputation Checker & Threat Intelligence Dashboard")
st.caption("Investigate suspicious IPv4/IPv6 addresses using AbuseIPDB & VirusTotal threat intelligence.")

history_df = fetch_history()

col1, col2, col3, col4 = st.columns(4)
with col1:
    st.metric("Total Investigations", len(history_df))
with col2:
    high_count = int((history_df["risk_classification"] == "High Risk").sum()) if not history_df.empty else 0
    st.metric("High Risk IPs", high_count)
with col3:
    med_count = int((history_df["risk_classification"] == "Medium Risk").sum()) if not history_df.empty else 0
    st.metric("Medium Risk IPs", med_count)
with col4:
    low_count = int((history_df["risk_classification"] == "Low Risk").sum()) if not history_df.empty else 0
    st.metric("Low Risk IPs", low_count)

st.divider()

# ------------------------------------------------------------------
# IP Search & Investigation Section
# ------------------------------------------------------------------
st.subheader("Investigate an IP Address")
search_col, btn_col = st.columns([4, 1])
with search_col:
    ip_input = st.text_input(
        "Enter IPv4 or IPv6 address",
        placeholder="e.g., 185.220.101.1 or 8.8.8.8",
        label_visibility="collapsed",
    )
with btn_col:
    investigate_btn = st.button("Analyze IP", type="primary", use_container_width=True)

if investigate_btn:
    is_valid, msg = validate_ip(ip_input)
    if not is_valid:
        st.error(msg)
    else:
        cleaned_ip = ip_input.strip()
        ip_type = get_ip_type(cleaned_ip)

        if ip_type != "Public" and not demo_mode:
            st.warning(f"`{cleaned_ip}` is a **{ip_type}** IP address. External APIs only track public IPs.")
        else:
            with st.spinner(f"Querying threat intelligence for {cleaned_ip}..."):
                result = calculate_risk_score(cleaned_ip, demo_mode=demo_mode)

            abuse = result["abuseipdb"]
            vt = result["virustotal"]

            # Save to SQLite
            save_investigation(
                ip_address=cleaned_ip,
                abuse_score=abuse.get("abuse_confidence_score") if abuse.get("status") == "success" else None,
                vt_malicious=vt.get("malicious") if vt.get("status") == "success" else None,
                vt_suspicious=vt.get("suspicious") if vt.get("status") == "success" else None,
                vt_harmless=vt.get("harmless") if vt.get("status") == "success" else None,
                risk_score=result["risk_score"],
                risk_classification=result["classification"],
            )

            # Display Risk Summary
            st.markdown("---")
            res_left, res_right = st.columns([1, 2])
            with res_left:
                st.plotly_chart(make_risk_gauge(result["risk_score"]), use_container_width=True)
            with res_right:
                st.markdown(f"### Target: `{cleaned_ip}` ({ip_type})")
                st.markdown(f"**Threat Classification:** {get_badge_html(result['classification'])}", unsafe_allow_html=True)
                st.write("")
                st.info(f"**Scoring Breakdown:** {result['explanation']}")
                if demo_mode:
                    st.caption("Showing sample data (Demo Mode is enabled).")

            # Provider Details Side-by-Side
            tab_abuse, tab_vt = st.tabs(["AbuseIPDB Report", "VirusTotal Report"])

            with tab_abuse:
                if abuse.get("status") == "success":
                    a1, a2, a3 = st.columns(3)
                    a1.metric("Abuse Confidence Score", f"{abuse['abuse_confidence_score']}%")
                    a2.metric("Total Reports", abuse["total_reports"])
                    a3.metric("Country", abuse["country_code"])

                    st.write(f"**ISP:** {abuse['isp']}")
                    st.write(f"**Usage Type:** {abuse['usage_type']}")
                    st.write(f"**Domain:** {abuse['domain']}")
                    st.write(f"**Last Reported:** {abuse['last_reported_at']}")
                else:
                    st.error(abuse.get("error", "AbuseIPDB lookup failed."))

            with tab_vt:
                if vt.get("status") == "success":
                    v1, v2, v3, v4 = st.columns(4)
                    v1.metric("Malicious", vt["malicious"])
                    v2.metric("Suspicious", vt["suspicious"])
                    v3.metric("Harmless", vt["harmless"])
                    v4.metric("Undetected", vt["undetected"])

                    st.write(f"**AS Owner:** {vt['as_owner']} | **Country:** {vt['country']}")

                    # Bar chart of VirusTotal categories
                    vt_chart_df = pd.DataFrame(
                        {
                            "Category": ["Malicious", "Suspicious", "Harmless", "Undetected"],
                            "Count": [vt["malicious"], vt["suspicious"], vt["harmless"], vt["undetected"]],
                        }
                    )
                    fig_vt = px.bar(
                        vt_chart_df,
                        x="Category",
                        y="Count",
                        color="Category",
                        color_discrete_map={
                            "Malicious": "#ef4444",
                            "Suspicious": "#f59e0b",
                            "Harmless": "#22c55e",
                            "Undetected": "#64748b",
                        },
                        template="plotly_dark",
                        title="VirusTotal Vendor Detection Breakdown",
                    )
                    fig_vt.update_layout(height=280, showlegend=False)
                    st.plotly_chart(fig_vt, use_container_width=True)

                    if vt.get("vendors"):
                        st.markdown("**Security Vendor Analysis**")
                        st.dataframe(pd.DataFrame(vt["vendors"]), use_container_width=True, hide_index=True)
                else:
                    st.error(vt.get("error", "VirusTotal lookup failed."))

            # Refresh history DataFrame after insert
            history_df = fetch_history()

# ------------------------------------------------------------------
# Investigation History, Charts & CSV Export
# ------------------------------------------------------------------
st.divider()
st.subheader("Investigation History")

if history_df.empty:
    st.info("No investigations recorded yet. Enter an IP address above to start.")
else:
    hist_left, hist_right = st.columns([2, 1])

    with hist_left:
        st.dataframe(history_df, use_container_width=True, hide_index=True)

    with hist_right:
        dist_df = history_df["risk_classification"].value_counts().reset_index()
        dist_df.columns = ["Classification", "Count"]
        fig_pie = px.pie(
            dist_df,
            names="Classification",
            values="Count",
            color="Classification",
            color_discrete_map={
                "Low Risk": "#22c55e",
                "Medium Risk": "#f59e0b",
                "High Risk": "#ef4444",
                "Unknown": "#64748b",
            },
            hole=0.45,
            template="plotly_dark",
            title="Threat Classification Distribution",
        )
        fig_pie.update_layout(height=300, margin=dict(l=10, r=10, t=40, b=10))
        st.plotly_chart(fig_pie, use_container_width=True)

    act1, act2, _ = st.columns([1, 1, 3])
    with act1:
        csv_data = history_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="Export History to CSV",
            data=csv_data,
            file_name="ip_investigation_history.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with act2:
        if st.button("Clear History", use_container_width=True):
            clear_history()
            st.success("History cleared.")
            st.rerun()
