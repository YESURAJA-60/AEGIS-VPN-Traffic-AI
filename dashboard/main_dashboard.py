import json
from pathlib import Path
import sys
from typing import Any, Dict

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import plotly.express as px
import streamlit as st
from config.settings import METRICS_JSON_PATH
from dashboard.ui_sections import (
    render_model_reports_tab,
    render_security_audit_tab,
    style_clean_chart,
)
from modules.advanced_cyber_intel import AdvancedCyberIntelEngine
from modules.database import DatabaseManager
from modules.realtime_engine import RealTimePacketEngine
from modules.report_generator import ReportGenerator
from modules.traffic_capture import TrafficCollector
from modules.train_model import ModelTrainer


@st.cache_resource
def get_realtime_engine() -> RealTimePacketEngine:
    return RealTimePacketEngine()


def _inject_enterprise_css() -> None:
    st.set_page_config(
        page_title="AEGIS-VPN | Enterprise Encrypted Traffic Intelligence",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(
        """
        <style>
        @keyframes cyberGridPan {
            0% { background-position: 0px 0px; }
            100% { background-position: 60px 60px; }
        }
        @keyframes radarPulse {
            0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.75); }
            70% { box-shadow: 0 0 0 11px rgba(16, 185, 129, 0); }
            100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
        }
        @keyframes primaryBtnPulse {
            0%, 100% { box-shadow: 0 0 12px rgba(14, 165, 233, 0.28); }
            50% { box-shadow: 0 0 22px rgba(56, 189, 248, 0.60); }
        }
        @keyframes holoSweep {
            0% { transform: translateX(-120%) skewX(-18deg); }
            100% { transform: translateX(260%) skewX(-18deg); }
        }
        @keyframes threatPulse {
            0%, 100% { border-left-color: #EF4444; box-shadow: 0 0 12px rgba(239, 68, 68, 0.2); }
            50% { border-left-color: #F87171; box-shadow: 0 0 24px rgba(239, 68, 68, 0.45); }
        }
        @keyframes floatIn {
            from { opacity: 0; transform: translateY(10px) scale(0.99); }
            to { opacity: 1; transform: translateY(0) scale(1); }
        }
        @keyframes packetFlow {
            0% { stroke-dashoffset: 240; }
            100% { stroke-dashoffset: 0; }
        }
        @keyframes nodeGlow {
            0%, 100% { filter: drop-shadow(0 0 5px rgba(56, 189, 248, 0.45)); }
            50% { filter: drop-shadow(0 0 14px rgba(56, 189, 248, 0.9)); }
        }

        /* Custom Sleek Scrollbar */
        ::-webkit-scrollbar { width: 7px; height: 7px; }
        ::-webkit-scrollbar-track { background: #060913; }
        ::-webkit-scrollbar-thumb { background: rgba(56, 189, 248, 0.3); border-radius: 6px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(56, 189, 248, 0.65); }

        .stApp {
            background-color: #050811;
            background-image:
                radial-gradient(circle at 82% 10%, rgba(14, 165, 233, 0.14) 0%, transparent 45%),
                radial-gradient(circle at 18% 88%, rgba(99, 102, 241, 0.12) 0%, transparent 45%),
                linear-gradient(rgba(30, 41, 59, 0.16) 1px, transparent 1px),
                linear-gradient(90deg, rgba(30, 41, 59, 0.16) 1px, transparent 1px);
            background-size: 100% 100%, 100% 100%, 60px 60px, 60px 60px;
            animation: cyberGridPan 20s linear infinite;
            color: #E2E8F0;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        }

        /* Sidebar Enterprise Glass & Neon Effects */
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, rgba(10, 15, 28, 0.97) 0%, rgba(5, 8, 17, 0.99) 100%);
            border-right: 1px solid rgba(56, 189, 248, 0.24);
            box-shadow: 8px 0 32px rgba(0, 0, 0, 0.55);
        }
        [data-testid="stSidebar"] h3 {
            background: linear-gradient(90deg, #F8FAFC 0%, #38BDF8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            font-weight: 700 !important;
            letter-spacing: -0.01em;
        }
        [data-testid="stSidebar"] hr {
            border-color: rgba(56, 189, 248, 0.16) !important;
        }
        [data-baseweb="select"] > div, [data-baseweb="input"] > div {
            background-color: rgba(15, 23, 42, 0.85) !important;
            border: 1px solid rgba(56, 189, 248, 0.25) !important;
            border-radius: 8px !important;
            transition: border-color 0.25s ease, box-shadow 0.25s ease;
        }
        [data-baseweb="select"] > div:hover, [data-baseweb="input"] > div:hover {
            border-color: #38BDF8 !important;
            box-shadow: 0 0 12px rgba(56, 189, 248, 0.22);
        }

        /* Global Button Upgrades */
        button[kind="primary"] {
            background: linear-gradient(135deg, #0284C7 0%, #0EA5E9 100%) !important;
            border: 1px solid rgba(125, 211, 252, 0.45) !important;
            color: #F8FAFC !important;
            font-weight: 600 !important;
            border-radius: 8px !important;
            animation: primaryBtnPulse 2.8s infinite;
            transition: transform 0.2s ease !important;
        }
        button[kind="primary"]:hover {
            transform: translateY(-2px);
        }
        button[kind="secondary"] {
            background: rgba(15, 23, 42, 0.78) !important;
            border: 1px solid rgba(51, 65, 85, 0.85) !important;
            color: #E2E8F0 !important;
            border-radius: 8px !important;
            transition: all 0.25s cubic-bezier(0.22, 1, 0.36, 1) !important;
        }
        button[kind="secondary"]:hover {
            border-color: #38BDF8 !important;
            color: #38BDF8 !important;
            background: rgba(14, 165, 233, 0.12) !important;
            transform: translateY(-2px);
            box-shadow: 0 4px 16px rgba(14, 165, 233, 0.2) !important;
        }

        /* Dataframes, Code Blocks & Expanders Glass Frame */
        [data-testid="stDataFrame"] {
            border: 1px solid rgba(56, 189, 248, 0.20) !important;
            border-radius: 10px !important;
            overflow: hidden;
            box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
        }
        [data-testid="stCodeBlock"] pre {
            background: rgba(10, 15, 28, 0.9) !important;
            border: 1px solid rgba(56, 189, 248, 0.25) !important;
            border-radius: 10px !important;
        }
        [data-testid="stExpander"] {
            background: rgba(15, 23, 42, 0.65) !important;
            border: 1px solid rgba(56, 189, 248, 0.20) !important;
            border-radius: 10px !important;
        }
        [data-testid="stFileUploaderDropzone"] {
            background: rgba(15, 23, 42, 0.6) !important;
            border: 1px dashed rgba(56, 189, 248, 0.4) !important;
            border-radius: 10px !important;
        }

        .topbar {
            position: relative;
            overflow: hidden;
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 16px 24px;
            background: linear-gradient(135deg, rgba(15, 23, 42, 0.94) 0%, rgba(15, 23, 42, 0.58) 100%);
            backdrop-filter: blur(14px);
            border: 1px solid rgba(56, 189, 248, 0.25);
            border-radius: 12px;
            box-shadow: 0 10px 36px rgba(0, 0, 0, 0.48);
            margin-bottom: 16px;
        }
        .topbar::after {
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            width: 38%;
            height: 100%;
            background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.14), transparent);
            animation: holoSweep 4.8s ease-in-out infinite;
            pointer-events: none;
        }
        .topbar-title {
            font-size: 1.18rem;
            font-weight: 600;
            background: linear-gradient(90deg, #F8FAFC 0%, #38BDF8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            letter-spacing: -0.01em;
            margin: 0;
        }
        .topbar-sub {
            font-size: 0.80rem;
            color: #94A3B8;
            margin: 4px 0 0 0;
        }
        .status-pill-live {
            display: inline-flex;
            align-items: center;
            gap: 9px;
            background: rgba(16, 185, 129, 0.16);
            color: #34D399;
            border: 1px solid rgba(16, 185, 129, 0.55);
            padding: 7px 16px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            white-space: nowrap;
            box-shadow: 0 0 16px rgba(16, 185, 129, 0.22);
        }
        .live-dot {
            width: 9px;
            height: 9px;
            background-color: #10B981;
            border-radius: 50%;
            display: inline-block;
            animation: radarPulse 1.6s infinite;
        }
        .status-pill-idle {
            background: rgba(100, 116, 139, 0.15);
            color: #94A3B8;
            border: 1px solid rgba(100, 116, 139, 0.35);
            padding: 7px 16px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            white-space: nowrap;
        }
        .pipeline-banner {
            background: rgba(15, 23, 42, 0.68);
            border: 1px solid rgba(56, 189, 248, 0.20);
            border-radius: 10px;
            padding: 8px 16px;
            margin-bottom: 16px;
            box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
        }
        .telemetry-pulse-strip {
            display: flex;
            flex-wrap: wrap;
            gap: 18px;
            align-items: center;
            background: linear-gradient(90deg, rgba(14, 165, 233, 0.10) 0%, rgba(15, 23, 42, 0.75) 100%);
            border: 1px solid rgba(56, 189, 248, 0.22);
            border-radius: 9px;
            padding: 9px 16px;
            font-size: 0.80rem;
            color: #CBD5E1;
            margin-bottom: 14px;
        }
        .telemetry-pulse-strip span b {
            color: #38BDF8;
        }
        .packet-stream-line {
            stroke-dasharray: 12 12;
            animation: packetFlow 2.2s linear infinite;
        }
        .packet-stream-line-fast {
            stroke-dasharray: 16 10;
            animation: packetFlow 0.85s linear infinite;
        }
        .ai-core-node {
            animation: nodeGlow 2.8s ease-in-out infinite;
        }
        .alert-strip {
            background: linear-gradient(90deg, rgba(239, 68, 68, 0.22) 0%, rgba(15, 23, 42, 0.72) 100%);
            border-left: 4px solid #EF4444;
            border-top: 1px solid rgba(239, 68, 68, 0.32);
            border-right: 1px solid rgba(239, 68, 68, 0.32);
            border-bottom: 1px solid rgba(239, 68, 68, 0.32);
            padding: 10px 16px;
            border-radius: 8px;
            color: #FCA5A5;
            font-size: 0.85rem;
            margin-bottom: 16px;
            animation: threatPulse 2.2s ease-in-out infinite;
        }
        div[data-testid="metric-container"] {
            background: linear-gradient(145deg, rgba(15, 23, 42, 0.86) 0%, rgba(15, 23, 42, 0.56) 100%);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(56, 189, 248, 0.18);
            border-radius: 12px;
            padding: 14px 18px;
            animation: floatIn 0.5s ease-out;
            transition: all 0.28s cubic-bezier(0.22, 1, 0.36, 1);
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.3);
        }
        div[data-testid="metric-container"]:hover {
            border-color: #38BDF8;
            transform: translateY(-3px);
            box-shadow: 0 12px 28px rgba(14, 165, 233, 0.22);
        }
        div[data-testid="metric-container"] label {
            color: #94A3B8 !important;
            font-size: 0.74rem !important;
            text-transform: uppercase;
            letter-spacing: 0.06em;
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 28px;
            background-color: transparent;
            border-bottom: 1px solid rgba(51, 65, 85, 0.6);
            padding-bottom: 0;
        }
        .stTabs [data-baseweb="tab"] {
            background-color: transparent;
            padding: 10px 4px;
            color: #64748B;
            font-weight: 500;
            font-size: 0.92rem;
            transition: color 0.2s ease;
        }
        .stTabs [aria-selected="true"] {
            background-color: transparent !important;
            color: #38BDF8 !important;
            border-bottom: 2px solid #38BDF8 !important;
            text-shadow: 0 0 12px rgba(56, 189, 248, 0.45);
        }
        #MainMenu {visibility: hidden;}
        footer {visibility: hidden;}
        header[data-testid="stHeader"] {background: transparent;}
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_animated_telemetry_pipeline(is_live: bool, active_model: str, high_risk: int) -> None:
    line_class = "packet-stream-line-fast" if is_live else "packet-stream-line"
    stream_color = "#EF4444" if high_risk > 0 else ("#10B981" if is_live else "#38BDF8")
    state_label = "ACTIVE HIGH-SPEED STREAM" if is_live else "STANDBY TELEMETRY BUS"

    svg_html = (
        '<div class="pipeline-banner">'
        '<svg width="100%" height="62" viewBox="0 0 1000 62" preserveAspectRatio="xMidYMid meet">'
        '<defs>'
        '<linearGradient id="pipeGrad" x1="0%" y1="0%" x2="100%" y2="0%">'
        '<stop offset="0%" stop-color="#0EA5E9" stop-opacity="0.25"/>'
        f'<stop offset="50%" stop-color="{stream_color}" stop-opacity="0.95"/>'
        '<stop offset="100%" stop-color="#6366F1" stop-opacity="0.25"/>'
        '</linearGradient>'
        '</defs>'
        '<line x1="175" y1="31" x2="825" y2="31" stroke="#1E293B" stroke-width="3" />'
        f'<line x1="175" y1="31" x2="825" y2="31" stroke="url(#pipeGrad)" stroke-width="3" class="{line_class}" />'
        '<rect x="15" y="12" width="165" height="38" rx="8" fill="#0F172A" stroke="#38BDF8" stroke-width="1.3"/>'
        '<text x="97" y="29" fill="#F8FAFC" font-size="11" font-weight="600" text-anchor="middle">NIC / VPN PACKETS</text>'
        '<text x="97" y="42" fill="#64748B" font-size="9" text-anchor="middle">Npcap + Scapy Stream</text>'
        '<rect x="285" y="12" width="180" height="38" rx="8" fill="#0F172A" stroke="#6366F1" stroke-width="1.3"/>'
        '<text x="375" y="29" fill="#F8FAFC" font-size="11" font-weight="600" text-anchor="middle">METADATA EXTRACTOR</text>'
        '<text x="375" y="42" fill="#94A3B8" font-size="9" text-anchor="middle">11 Flow Features + Entropy</text>'
        f'<rect x="565" y="10" width="195" height="42" rx="8" fill="#0F172A" stroke="{stream_color}" stroke-width="1.6" class="ai-core-node"/>'
        f'<text x="662" y="28" fill="#F8FAFC" font-size="11" font-weight="700" text-anchor="middle">{active_model.upper()} + ISO-FOREST</text>'
        f'<text x="662" y="42" fill="{stream_color}" font-size="9" font-weight="600" text-anchor="middle">{state_label}</text>'
        '<rect x="825" y="12" width="160" height="38" rx="8" fill="#0F172A" stroke="#10B981" stroke-width="1.3"/>'
        '<text x="905" y="29" fill="#F8FAFC" font-size="11" font-weight="600" text-anchor="middle">SOC XAI &amp; MITRE</text>'
        '<text x="905" y="42" fill="#34D399" font-size="9" text-anchor="middle">Zero-Decryption Audit</text>'
        '</svg>'
        '</div>'
    )
    st.markdown(svg_html, unsafe_allow_html=True)


def _load_metrics() -> Dict[str, Any]:
    if not METRICS_JSON_PATH.exists():
        return {}
    try:
        with open(METRICS_JSON_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def main() -> None:
    _inject_enterprise_css()
    db = DatabaseManager()
    engine = get_realtime_engine()
    reporter = ReportGenerator()
    metrics = _load_metrics()

    iface_options = TrafficCollector().get_available_interfaces()
    iface_labels = [item["label"] for item in iface_options]
    iface_map = {item["label"]: item["value"] for item in iface_options}

    active_model = metrics.get("selected_classifier", "XGBoost")
    model_acc = metrics.get("models", {}).get(active_model, {}).get("accuracy", 0.0) * 100

    with st.sidebar:
        st.markdown("### Security Console")
        st.caption("Encrypted Traffic Intelligence")
        st.markdown("---")

        selected_iface_label = st.selectbox("Network Interface", iface_labels)
        selected_iface_val = iface_map.get(selected_iface_label, "")

        c1, c2 = st.columns(2)
        with c1:
            if st.button("Start Live", type="primary", use_container_width=True):
                engine.start(iface=selected_iface_val)
                st.rerun()
        with c2:
            if st.button("Stop", use_container_width=True):
                engine.stop()
                st.rerun()

        st.markdown("---")
        st.caption("Threat Simulation Sandbox")
        if st.button("Simulate C2 Beacon", use_container_width=True):
            engine.inject_attack_simulation("C2_BEACON")
            st.rerun()
        if st.button("Simulate Tunnel Burst", use_container_width=True):
            engine.inject_attack_simulation("DDOS_BURST")
            st.rerun()

        st.markdown("---")
        st.caption("System Controls")
        if st.button("Retrain Models", use_container_width=True):
            ModelTrainer().train_all()
            st.rerun()
        if st.button("Clear History", use_container_width=True):
            db.clear_all_data()
            engine.total_live_packets = 0
            st.rerun()

        st.markdown("---")
        st.caption(f"Engine: {active_model} ({model_acc:.1f}%)")
        st.caption("Privacy Mode: Zero Payload Decryption")

    run_interval = 2 if engine.is_running() else None

    @st.fragment(run_every=run_interval)
    def render_workspace() -> None:
        status_html = (
            f'<span class="status-pill-live"><span class="live-dot"></span>LIVE STREAMING ({engine.total_live_packets:,} PKTS)</span>'
            if engine.is_running()
            else '<span class="status-pill-idle">○ STANDBY</span>'
        )
        st.markdown(
            f"""
            <div class="topbar">
                <div>
                    <p class="topbar-title">AI-Based VPN Encrypted Traffic Classification and Real-Time Network Security Monitoring System</p>
                    <p class="topbar-sub">Real-Time Flow Telemetry • {active_model} Classifier • Isolation Forest</p>
                </div>
                <div>{status_html}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        flows_df = db.get_recent_flows(limit=500)
        alerts_df = db.get_alerts(limit=500)

        total_flows = len(flows_df)
        vpn_count = int(flows_df["is_vpn"].sum()) if (not flows_df.empty and "is_vpn" in flows_df.columns) else 0
        anom_count = int(flows_df["is_anomaly"].sum()) if (not flows_df.empty and "is_anomaly" in flows_df.columns) else 0
        high_risk = (
            int((flows_df["threat_level"] == "HIGH").sum())
            if (not flows_df.empty and "threat_level" in flows_df.columns)
            else 0
        )

        _render_animated_telemetry_pipeline(engine.is_running(), active_model, high_risk)

        if high_risk > 0 and not alerts_df.empty:
            latest_alert = alerts_df.iloc[0]
            st.markdown(
                f"""
                <div class="alert-strip">
                    <strong>ACTIVE HIGH-RISK DETECTION ({high_risk} Flagged Flows):</strong>
                    Latest — {latest_alert.get('alert_type', 'Threat')} from <code>{latest_alert.get('src_ip', '')}</code> to <code>{latest_alert.get('dst_ip', '')}</code>
                </div>
                """,
                unsafe_allow_html=True,
            )

        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Captured Packets", f"{engine.total_live_packets:,}")
        k2.metric("Analyzed Flows", f"{total_flows:,}")
        k3.metric("VPN Tunnels", f"{vpn_count:,}")
        k4.metric("Anomalies", f"{anom_count:,}")
        k5.metric("High-Risk Alerts", f"{high_risk:,}")

        st.write("")

        tab_live, tab_security, tab_models = st.tabs(
            [
                "Live Monitor",
                f"Security & Threat Audit ({len(alerts_df)})",
                "AI Model & Reports",
            ]
        )

        with tab_live:
            if not flows_df.empty:
                q_ips = st.session_state.get("quarantined_ips", set())
                enriched_live = AdvancedCyberIntelEngine().analyze_advanced_telemetry(flows_df, q_ips)

                avg_pkt = enriched_live["total_bytes"].sum() / max(enriched_live["packet_count"].sum(), 1)
                avg_kbps = (enriched_live["total_bytes"] / enriched_live["flow_duration"].clip(lower=0.001)).mean() / 1024.0
                tls_count = int(enriched_live["cipher_profile"].str.contains("TLS|WireGuard|OpenVPN|IKEv2", na=False).sum())

                st.markdown(
                    f"""
                    <div class="telemetry-pulse-strip">
                        <span>Encrypted Sessions: <b>{tls_count} / {len(enriched_live)}</b></span>
                        <span>•</span>
                        <span>Mean Packet Payload: <b>{avg_pkt:.1f} Bytes</b></span>
                        <span>•</span>
                        <span>Mean Flow Bandwidth: <b>{avg_kbps:.1f} KB/s</b></span>
                        <span>•</span>
                        <span>Quarantined IPs: <b>{len(q_ips)}</b></span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                c1, c2 = st.columns([1.45, 1])
                with c1:
                    stream_df = enriched_live.head(40).iloc[::-1].copy()
                    stream_df["bytes_per_sec"] = stream_df["total_bytes"] / stream_df["flow_duration"].clip(lower=0.001)
                    fig_vol = px.area(
                        stream_df,
                        x="id",
                        y="bytes_per_sec",
                        color="predicted_category",
                        color_discrete_sequence=["#0EA5E9", "#6366F1", "#10B981", "#F59E0B", "#EC4899"],
                        title="Live Network Throughput (Bytes / Sec)",
                    )
                    st.plotly_chart(style_clean_chart(fig_vol), use_container_width=True)

                with c2:
                    cat_df = enriched_live["predicted_category"].value_counts().reset_index()
                    fig_cat = px.pie(
                        cat_df,
                        names="predicted_category",
                        values="count",
                        hole=0.62,
                        color_discrete_sequence=["#0EA5E9", "#6366F1", "#10B981", "#F59E0B", "#EC4899"],
                        title="Traffic Classification Share",
                    )
                    st.plotly_chart(style_clean_chart(fig_cat), use_container_width=True)

                st.markdown("##### Live Network Flows & Endpoint Attribution")
                desired_cols = [
                    "timestamp",
                    "policy_status",
                    "src_ip",
                    "dst_ip",
                    "endpoint_zone",
                    "dst_port",
                    "protocol",
                    "cipher_profile",
                    "packet_count",
                    "is_vpn",
                    "predicted_category",
                    "threat_level",
                ]
                available_cols = [c for c in desired_cols if c in enriched_live.columns]
                st.dataframe(
                    enriched_live[available_cols].head(20),
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.caption("No live traffic recorded yet. Select your active Wi-Fi/VPN interface on the left and click 'Start Live'.")

        with tab_security:
            render_security_audit_tab(flows_df, alerts_df)

        with tab_models:
            render_model_reports_tab(flows_df, alerts_df, metrics, reporter)

    render_workspace()


if __name__ == "__main__":
    main()