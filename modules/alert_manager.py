from typing import List
import pandas as pd
from modules.database import DatabaseManager


class AlertManager:
    """அச்சுறுத்தல்கள் மற்றும் முக்கிய Anomalies-க்கு Alerts உருவாக்கி சேமிக்கும் வகுப்பு."""

    def __init__(self, db_manager: DatabaseManager | None = None) -> None:
        self.db = db_manager or DatabaseManager()

    def process_flows_and_generate_alerts(self, flows_df: pd.DataFrame) -> List[int]:
        """Flows DataFrame-ஐச் சரிபார்த்து தேவையான Alerts-ஐ SQLite-இல் சேமிக்கிறது."""
        if flows_df is None or flows_df.empty:
            return []

        created_ids: List[int] = []

        for _, row in flows_df.iterrows():
            threat_level = str(row.get("threat_level", "LOW")).upper()
            is_anom = int(row.get("is_anomaly", 0) or 0)

            if threat_level in {"HIGH", "MEDIUM"} or is_anom == 1:
                severity = "HIGH" if threat_level == "HIGH" else "MEDIUM"
                alert_type = (
                    "Suspicious Encrypted/Network Threat"
                    if threat_level == "HIGH"
                    else "Anomalous Traffic Pattern"
                )
                src_ip = str(row.get("src_ip", "0.0.0.0"))
                dst_ip = str(row.get("dst_ip", "0.0.0.0"))
                cat = str(row.get("predicted_category", "Unknown"))
                pps = float(row.get("packets_per_sec", 0.0) or 0.0)
                reason = str(row.get("threat_reason", "Flagged by analyzer"))

                desc = (
                    f"{reason} | Category: {cat} | Rate: {pps:.1f} pkt/s | "
                    f"VPN Flag: {int(row.get('is_vpn', 0) or 0)}"
                )

                alert_id = self.db.insert_alert(
                    severity=severity,
                    alert_type=alert_type,
                    description=desc,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    timestamp=str(row.get("timestamp", "")),
                )
                created_ids.append(alert_id)

        return created_ids