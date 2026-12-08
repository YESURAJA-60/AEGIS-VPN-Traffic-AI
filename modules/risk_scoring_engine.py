from typing import Any, Dict, List
import pandas as pd


class HostRiskEngine:
    """ஒவ்வொரு Host IP-க்கும் Dynamic Risk Score (0-100) மற்றும் SOC Containment Playbook உருவாக்கும் வகுப்பு."""

    def compute_host_risk_table(self, flows_df: pd.DataFrame) -> pd.DataFrame:
        if flows_df is None or flows_df.empty:
            return pd.DataFrame(
                columns=["Host IP", "Total Flows", "VPN Tunnels", "Anomalies", "High Threats", "Risk Score", "Posture"]
            )

        rows: List[Dict[str, Any]] = []
        for src_ip, group in flows_df.groupby("src_ip"):
            total_f = len(group)
            vpn_f = int(group["is_vpn"].sum()) if "is_vpn" in group.columns else 0
            anom_f = int(group["is_anomaly"].sum()) if "is_anomaly" in group.columns else 0
            high_f = int((group["threat_level"] == "HIGH").sum()) if "threat_level" in group.columns else 0
            med_f = int((group["threat_level"] == "MEDIUM").sum()) if "threat_level" in group.columns else 0

            # Weighted Risk Formula (0 to 100)
            raw_score = (high_f * 28.0) + (med_f * 10.0) + (anom_f * 6.0) + (vpn_f * 1.5)
            risk_score = round(min(raw_score, 100.0), 1)

            if risk_score >= 70.0:
                posture = "CRITICAL"
            elif risk_score >= 35.0:
                posture = "ELEVATED"
            else:
                posture = "HEALTHY"

            rows.append(
                {
                    "Host IP": str(src_ip),
                    "Total Flows": total_f,
                    "VPN Tunnels": vpn_f,
                    "Anomalies": anom_f,
                    "High Threats": high_f,
                    "Risk Score": risk_score,
                    "Posture": posture,
                }
            )

        return pd.DataFrame(rows).sort_values("Risk Score", ascending=False).reset_index(drop=True)

    def get_soc_playbook(self, attack_type: str, dst_ip: str, dst_port: int, protocol: str) -> Dict[str, str]:
        atk = attack_type.lower()
        if "c2" in atk:
            return {
                "incident_class": "Command & Control (C2) Beaconing via Encrypted Tunnel",
                "containment_action": f"Isolate endpoint session and block outbound {protocol} traffic to {dst_ip}:{dst_port}.",
                "firewall_rule": f"netsh advfirewall firewall add rule name=\"AEGIS_BLOCK_{dst_ip}\" dir=out action=block remoteip={dst_ip} protocol={protocol} remoteport={dst_port}",
            }
        if "scan" in atk:
            return {
                "incident_class": "Internal Network Reconnaissance / Port Probing",
                "containment_action": "Enforce micro-segmentation ACL and inspect host for unauthorized scanning tools.",
                "firewall_rule": f"netsh advfirewall firewall add rule name=\"AEGIS_RATE_LIMIT_{dst_ip}\" dir=out action=block remoteip={dst_ip}",
            }
        if "burst" in atk:
            return {
                "incident_class": "Volumetric Encrypted Tunnel Flood / Data Exfiltration Risk",
                "containment_action": f"Apply QoS bandwidth throttling on port {dst_port} and audit destination endpoint {dst_ip}.",
                "firewall_rule": f"netsh advfirewall firewall add rule name=\"AEGIS_THROTTLE_{dst_ip}\" dir=out action=block remoteip={dst_ip} protocol={protocol} remoteport={dst_port}",
            }
        return {
            "incident_class": "Statistical Behavioral Outlier",
            "containment_action": "Continue passive metadata monitoring; no immediate block required unless repetition occurs.",
            "firewall_rule": "# Passive Watch Mode — No Block Applied",
        }