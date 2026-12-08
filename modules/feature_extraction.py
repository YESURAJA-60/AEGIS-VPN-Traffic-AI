from datetime import datetime
from typing import Any, Dict, List
import numpy as np
import pandas as pd


class FeatureExtractor:
    """பாக்கெட் Metadata-விலிருந்து Flow-level ML Features பிரித்தெடுக்கும் வகுப்பு."""

    FEATURE_COLUMNS: List[str] = [
        "src_port",
        "dst_port",
        "packet_count",
        "total_bytes",
        "mean_packet_size",
        "std_packet_size",
        "flow_duration",
        "mean_iat",
        "std_iat",
        "packets_per_sec",
        "bytes_per_sec",
    ]

    def extract_flows(self, packets: List[Dict[str, Any]]) -> pd.DataFrame:
        """பாக்கெட் பட்டியலை Network Flows-ஆக மாற்றி ML Features உருவாக்குகிறது."""
        if not packets:
            return pd.DataFrame(
                columns=["timestamp", "src_ip", "dst_ip", "protocol"] + self.FEATURE_COLUMNS
            )

        grouped_flows: Dict[tuple, List[Dict[str, Any]]] = {}

        for pkt in packets:
            flow_key = (
                str(pkt.get("src_ip", "0.0.0.0")),
                str(pkt.get("dst_ip", "0.0.0.0")),
                int(pkt.get("src_port", 0)),
                int(pkt.get("dst_port", 0)),
                str(pkt.get("protocol", "OTHER")),
            )
            grouped_flows.setdefault(flow_key, []).append(pkt)

        flow_rows: List[Dict[str, Any]] = []

        for (src_ip, dst_ip, src_port, dst_port, protocol), pkts in grouped_flows.items():
            # நேர அடிப்படையில் பாக்கெட்டுகளை வரிசைப்படுத்துதல்
            pkts_sorted = sorted(pkts, key=lambda x: float(x.get("epoch_time", 0.0)))
            times = np.array([float(p.get("epoch_time", 0.0)) for p in pkts_sorted], dtype=float)
            sizes = np.array([float(p.get("packet_size", 0.0)) for p in pkts_sorted], dtype=float)

            packet_count = int(len(pkts_sorted))
            total_bytes = int(np.sum(sizes))
            mean_packet_size = float(np.mean(sizes)) if packet_count > 0 else 0.0
            std_packet_size = float(np.std(sizes)) if packet_count > 1 else 0.0

            if packet_count > 1:
                duration = float(max(times[-1] - times[0], 1e-4))
                iats = np.diff(times)
                iats = np.maximum(iats, 0.0)
                mean_iat = float(np.mean(iats))
                std_iat = float(np.std(iats))
            else:
                duration = 0.01
                mean_iat = 0.0
                std_iat = 0.0

            packets_per_sec = float(packet_count / duration)
            bytes_per_sec = float(total_bytes / duration)

            ts_str = str(
                pkts_sorted[-1].get("timestamp")
                or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )

            flow_rows.append(
                {
                    "timestamp": ts_str,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": protocol,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "packet_count": packet_count,
                    "total_bytes": total_bytes,
                    "mean_packet_size": round(mean_packet_size, 2),
                    "std_packet_size": round(std_packet_size, 2),
                    "flow_duration": round(duration, 4),
                    "mean_iat": round(mean_iat, 4),
                    "std_iat": round(std_iat, 4),
                    "packets_per_sec": round(packets_per_sec, 2),
                    "bytes_per_sec": round(bytes_per_sec, 2),
                }
            )

        return pd.DataFrame(flow_rows)