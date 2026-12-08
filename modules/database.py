import sqlite3
from datetime import datetime
from typing import Any, Dict, Optional
import pandas as pd
from config.settings import DB_PATH


class DatabaseManager:
    """SQLite தரவுத்தளத்தை நிர்வகிக்கும் வகுப்பு."""

    def __init__(self, db_path: str = str(DB_PATH)) -> None:
        self.db_path = str(db_path)
        self._initialize_tables()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize_tables(self) -> None:
        """Traffic Flows மற்றும் Security Alerts அட்டவணைகளை உருவாக்குகிறது."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS traffic_flows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    packet_count INTEGER,
                    total_bytes INTEGER,
                    flow_duration REAL,
                    mean_iat REAL,
                    is_vpn INTEGER,
                    vpn_confidence REAL,
                    predicted_category TEXT,
                    category_confidence REAL,
                    is_anomaly INTEGER,
                    anomaly_score REAL,
                    threat_level TEXT
                )
                """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    description TEXT NOT NULL,
                    status TEXT DEFAULT 'OPEN'
                )
                """
            )

            conn.commit()

    def insert_traffic_flow(self, flow_data: Dict[str, Any]) -> int:
        """ஒரு Network Flow மற்றும் அதன் AI கணிப்புகளைச் சேமிக்கிறது."""
        ts = flow_data.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO traffic_flows (
                    timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                    packet_count, total_bytes, flow_duration, mean_iat,
                    is_vpn, vpn_confidence, predicted_category, category_confidence,
                    is_anomaly, anomaly_score, threat_level
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    flow_data.get("src_ip", "0.0.0.0"),
                    flow_data.get("dst_ip", "0.0.0.0"),
                    int(flow_data.get("src_port", 0)),
                    int(flow_data.get("dst_port", 0)),
                    str(flow_data.get("protocol", "OTHER")),
                    int(flow_data.get("packet_count", 1)),
                    int(flow_data.get("total_bytes", 0)),
                    float(flow_data.get("flow_duration", 0.0)),
                    float(flow_data.get("mean_iat", 0.0)),
                    int(flow_data.get("is_vpn", 0)),
                    float(flow_data.get("vpn_confidence", 0.0)),
                    str(flow_data.get("predicted_category", "Unknown")),
                    float(flow_data.get("category_confidence", 0.0)),
                    int(flow_data.get("is_anomaly", 0)),
                    float(flow_data.get("anomaly_score", 0.0)),
                    str(flow_data.get("threat_level", "LOW")),
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def insert_alert(
        self,
        severity: str,
        alert_type: str,
        description: str,
        src_ip: str = "0.0.0.0",
        dst_ip: str = "0.0.0.0",
        timestamp: Optional[str] = None,
    ) -> int:
        """புதிய Security Alert-ஐப் பதிவு செய்கிறது."""
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO security_alerts (
                    timestamp, severity, alert_type, src_ip, dst_ip, description, status
                ) VALUES (?, ?, ?, ?, ?, ?, 'OPEN')
                """,
                (ts, severity, alert_type, src_ip, dst_ip, description),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def get_recent_flows(self, limit: int = 200) -> pd.DataFrame:
        """அண்மைய Traffic Flows தரவுகளை DataFrame-ஆக எடுக்கிறது."""
        with self._get_connection() as conn:
            query = "SELECT * FROM traffic_flows ORDER BY id DESC LIMIT ?"
            return pd.read_sql_query(query, conn, params=(limit,))

    def get_alerts(self, limit: int = 200) -> pd.DataFrame:
        """Security Alerts வரலாற்றை DataFrame-ஆக எடுக்கிறது."""
        with self._get_connection() as conn:
            query = "SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?"
            return pd.read_sql_query(query, conn, params=(limit,))

    def clear_all_data(self) -> None:
        """தரவுத்தளத்தில் உள்ள பழைய Flows மற்றும் Alerts அனைத்தையும் அழிக்கிறது."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM traffic_flows")
            cursor.execute("DELETE FROM security_alerts")
            conn.commit()