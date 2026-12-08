from typing import Any, Dict
import pandas as pd
import plotly.express as px
import streamlit as st
from config.settings import (
    ANOMALY_CONTAMINATION,
    DEFAULT_FLOW_TIMEOUT,
    HIGH_RISK_PACKET_RATE,
    KNOWN_VPN_PORTS,
)
from modules.advanced_cyber_intel import AdvancedCyberIntelEngine
from modules.database import DatabaseManager
from modules.pcap_analyzer import PcapForensicAnalyzer
from modules.report_generator import ReportGenerator
from modules.risk_scoring_engine import HostRiskEngine
from modules.spectral_mitre_engine import SpectralMitreEngine
from modules.threat_detection import ThreatDetector
from modules.topology_graph import build_cyber_topology_graph


def style_clean_chart(fig: Any) -> Any:
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15, 23, 42, 0.45)",
        font=dict(color="#CBD5E1", family="Inter, -apple-system, sans-serif", size=12),
        title_font=dict(size=14, color="#F8FAFC"),
        margin=dict(l=12, r=12, t=38, b=12),
        xaxis=dict(gridcolor="rgba(51, 65, 85, 0.3)", zeroline=False),
        yaxis=dict(gridcolor="rgba(51, 65, 85, 0.3)", zeroline=False),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    return fig


def render_security_audit_tab(flows_df: pd.DataFrame, alerts_df: pd.DataFrame) -> None:
    if flows_df.empty:
        st.caption("No network flows recorded yet. Click 'Start Live' in the left panel.")
        return

    if "quarantined_ips" not in st.session_state:
        st.session_state["quarantined_ips"] = set()

    cyber_intel = AdvancedCyberIntelEngine()
    enriched_df = ThreatDetector().evaluate_dataframe(flows_df)
    enriched_df = SpectralMitreEngine().enrich_with_spectral_and_mitre(enriched_df)
    enriched_df = cyber_intel.analyze_advanced_telemetry(enriched_df, st.session_state["quarantined_ips"])
    risk_engine = HostRiskEngine()

    # Interactive Cyber Topology Map
    topo_fig = build_cyber_topology_graph(enriched_df, st.session_state["quarantined_ips"])
    st.plotly_chart(topo_fig, use_container_width=True)

    flagged_df = enriched_df[enriched_df["threat_level"].isin(["HIGH", "MEDIUM"])]

    if not flagged_df.empty:
        st.markdown("##### Automated Incident Response & Forensic Containment")
        options = [
            f"[{r['threat_level']}] {r['src_ip']} -> {r['dst_ip']}:{r['dst_port']} | {r['attack_type']} ({r['crypto_fingerprint']})"
            for _, r in flagged_df.head(15).iterrows()
        ]
        idx = st.selectbox("Select Flagged Incident", range(len(options)), format_func=lambda i: options[i])
        target = flagged_df.iloc[idx]
        target_dst = str(target["dst_ip"])
        pb = risk_engine.get_soc_playbook(
            str(target["attack_type"]),
            target_dst,
            int(target["dst_port"]),
            str(target["protocol"]),
        )
        c_info, c_act1, c_act2 = st.columns([2.6, 1, 1])
        with c_info:
            st.markdown(
                f"**MITRE ATT&CK®:** `{target['mitre_id']}` • **Cipher:** `{target['cipher_profile']}` • **Zone:** `{target['endpoint_zone']}`"
            )
            st.markdown(f"**Containment Action:** {pb['containment_action']}")
        with c_act1:
            is_blocked = target_dst in st.session_state["quarantined_ips"]
            btn_label = "Release IP" if is_blocked else "Quarantine IP"
            if st.button(btn_label, use_container_width=True):
                if is_blocked:
                    st.session_state["quarantined_ips"].discard(target_dst)
                else:
                    st.session_state["quarantined_ips"].add(target_dst)
                st.rerun()
        with c_act2:
            if st.button("Export Forensic JSON", type="primary", use_container_width=True):
                f_path = cyber_intel.export_forensic_incident_bundle(target.to_dict())
                st.success(f"Saved: {f_path.name}")

        st.code(pb["firewall_rule"], language="powershell")
    else:
        st.success("All monitored network flows are operating within normal baseline parameters.")

    if st.session_state["quarantined_ips"]:
        st.caption(f"Active Quarantined Endpoints: {', '.join(sorted(st.session_state['quarantined_ips']))}")

    st.markdown("##### Deep Metadata, Cryptographic Fingerprint & XAI Audit Log")
    f_col1, f_col2 = st.columns([1.2, 1.8])
    with f_col1:
        sev_filter = st.radio("Severity", ["ALL", "HIGH", "MEDIUM", "LOW"], horizontal=True)
    with f_col2:
        ip_query = st.text_input("Search IP, Port, Cipher, or MITRE ID", placeholder="e.g., 142.250 or 51820 or T1071")

    view_df = enriched_df if sev_filter == "ALL" else enriched_df[enriched_df["threat_level"] == sev_filter]
    if ip_query.strip():
        q = ip_query.strip().lower()
        mask = view_df.astype(str).apply(lambda col: col.str.lower().str.contains(q, na=False)).any(axis=1)
        view_df = view_df[mask]

    display_cols = [
        "timestamp",
        "policy_status",
        "src_ip",
        "dst_ip",
        "endpoint_zone",
        "crypto_fingerprint",
        "cipher_profile",
        "predicted_category",
        "mitre_id",
        "threat_level",
        "xai_explanation",
    ]
    avail_cols = [c for c in display_cols if c in view_df.columns]
    st.dataframe(view_df[avail_cols].head(50), use_container_width=True, hide_index=True)

    if not alerts_df.empty:
        st.markdown("##### Security Alert History")
        st.dataframe(
            alerts_df[["timestamp", "severity", "alert_type", "src_ip", "dst_ip", "description"]].head(30),
            use_container_width=True,
            hide_index=True,
        )


def render_model_reports_tab(
    flows_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    metrics: Dict[str, Any],
    reporter: ReportGenerator,
) -> None:
    c_left, c_right = st.columns([1.35, 1])

    with c_left:
        st.markdown("##### Machine Learning Evaluation Benchmark")
        if metrics:
            models_dict = metrics.get("models", {})
            rows = [
                {
                    "Model": name,
                    "Accuracy": f"{vals.get('accuracy', 0)*100:.2f}%",
                    "5-Fold CV F1": f"{vals.get('cv_5fold_f1_mean', 0)*100:.2f}%",
                    "Weighted F1": f"{vals.get('f1_weighted', 0)*100:.2f}%",
                    "ROC-AUC": f"{vals.get('roc_auc_ovr', 0):.4f}",
                }
                for name, vals in models_dict.items()
            ]
            if rows:
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            sel_m = st.selectbox("Confusion Matrix Model", list(models_dict.keys()) or ["XGBoost"])
            if sel_m in models_dict:
                cm = models_dict[sel_m].get("confusion_matrix", [])
                classes = metrics.get("classes", [])
                if cm:
                    fig_cm = px.imshow(
                        cm,
                        text_auto=True,
                        x=classes,
                        y=classes,
                        color_continuous_scale="Blues",
                        title=f"Confusion Matrix — {sel_m}",
                    )
                    st.plotly_chart(style_clean_chart(fig_cm), use_container_width=True)
        else:
            st.caption("No model metrics found. Click 'Retrain Models' in the sidebar.")

    with c_right:
        st.markdown("##### Offline PCAP Forensic Analyzer")
        pcap_file = st.file_uploader("Upload Wireshark / ISCX .pcap file", type=["pcap", "pcapng"])
        if pcap_file is not None and st.button("Analyze PCAP with AI", use_container_width=True):
            with st.spinner("Running zero-decryption AI analysis on PCAP..."):
                pcap_df = PcapForensicAnalyzer().analyze_pcap_bytes(pcap_file.read())
            if pcap_df.empty:
                st.warning("No IPv4 packets found in uploaded PCAP.")
            else:
                db = DatabaseManager()
                for _, r in pcap_df.iterrows():
                    db.insert_traffic_flow(r.to_dict())
                st.success(f"Analyzed {len(pcap_df)} flows from {pcap_file.name}.")
                st.rerun()

        st.markdown("---")
        st.markdown("##### Export Compliance Reports")
        if st.button("Generate CSV & HTML Audit Report", type="primary", use_container_width=True):
            csv_p = reporter.export_flows_csv(flows_df)
            html_p = reporter.export_summary_html(flows_df, alerts_df)
            st.success(f"Saved in reports/: {csv_p.name} & {html_p.name}")

        if not flows_df.empty:
            st.download_button(
                "Download Flows CSV",
                data=flows_df.to_csv(index=False).encode("utf-8"),
                file_name="vpn_traffic_flows.csv",
                mime="text/csv",
                use_container_width=True,
            )

        st.markdown("---")
        with st.expander("Active Detection Thresholds"):
            st.json(
                {
                    "flow_timeout_sec": DEFAULT_FLOW_TIMEOUT,
                    "monitored_vpn_ports": sorted(list(KNOWN_VPN_PORTS)),
                    "anomaly_contamination": ANOMALY_CONTAMINATION,
                    "high_risk_pps_threshold": HIGH_RISK_PACKET_RATE,
                }
            )