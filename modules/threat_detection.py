from typing import List
import pandas as pd
from config.settings import HIGH_RISK_PACKET_RATE


class ThreatDetector:
    """C2 Beaconing, Port Scan, Behavioral Anomaly மற்றும் Explainable AI (XAI) காரணங்களை மதிப்பிடும் வகுப்பு."""

    def evaluate_dataframe(self, flows_df: pd.DataFrame) -> pd.DataFrame:
        if flows_df is None or flows_df.empty:
            return flows_df

        df = flows_df.copy()
        levels: List[str] = []
        reasons: List[str] = []
        attack_types: List[str] = []
        xai_explanations: List[str] = []

        # ஒரே Source IP எத்தனை வெவ்வேறு Destination Ports-ஐத் தொடுகிறது (Port Scan Check)
        port_spread = df.groupby("src_ip")["dst_port"].nunique().to_dict() if "src_ip" in df.columns else {}

        for _, row in df.iterrows():
            src_ip = str(row.get("src_ip", "0.0.0.0"))
            is_anom = int(row.get("is_anomaly", 0) or 0)
            anom_score = float(row.get("anomaly_score", 0.0) or 0.0)
            pps = float(row.get("packets_per_sec", 0.0) or 0.0)
            dst_port = int(row.get("dst_port", 0) or 0)
            pkt_cnt = int(row.get("packet_count", 1) or 1)
            mean_pkt = float(row.get("mean_packet_size", 0.0) or 0.0)
            mean_iat = float(row.get("mean_iat", 0.0) or 0.0)
            std_iat = float(row.get("std_iat", 0.0) or 0.0)
            cat = str(row.get("predicted_category", "Unknown"))

            # 1. C2 Beaconing Detection (மிகக் குறைந்த IAT மாறுபாடு + தொடர் பாக்கெட்டுகள்)
            iat_cv = (std_iat / mean_iat) if mean_iat > 0.001 else 1.0
            is_c2_beacon = (pkt_cnt >= 8 and 0.05 <= mean_iat <= 2.0 and iat_cv < 0.08 and mean_pkt < 350)

            # 2. Port Scan Detection
            unique_ports = port_spread.get(src_ip, 1)
            is_port_scan = unique_ports >= 6

            # 3. High-Rate Volumetric Burst / DDoS-like
            high_rate = pps >= HIGH_RISK_PACKET_RATE
            unusual_port = dst_port in {22, 23, 3389, 4444, 8080, 1337}

            if is_c2_beacon:
                levels.append("HIGH")
                attack_types.append("Encrypted C2 Beaconing")
                reasons.append(f"Periodic Automated Beacon Detected (IAT Jitter CV={iat_cv:.3f})")
            elif is_port_scan:
                levels.append("HIGH")
                attack_types.append("Reconnaissance / Port Scan")
                reasons.append(f"Host probed {unique_ports} distinct destination ports")
            elif is_anom == 1 and (high_rate or anom_score >= 0.72 or unusual_port):
                levels.append("HIGH")
                attack_types.append("Volumetric Burst / Suspicious Tunnel")
                reasons.append(f"High Packet Rate ({pps:.1f} pps) + Isolation Forest Outlier ({anom_score})")
            elif is_anom == 1 or high_rate:
                levels.append("MEDIUM")
                attack_types.append("Statistical Outlier")
                reasons.append(f"Behavioral Deviation (Anomaly Score={anom_score})")
            else:
                levels.append("LOW")
                attack_types.append("Benign / Normal")
                reasons.append("Normal Flow Rhythm")

            # Explainable AI (XAI) Human-Readable Attribution
            xai_explanations.append(
                f"Classified as {cat} because AvgPkt={mean_pkt:.0f}B, MeanIAT={mean_iat:.3f}s, Rate={pps:.1f}pps"
            )

        df["threat_level"] = levels
        df["attack_type"] = attack_types
        df["threat_reason"] = reasons
        df["xai_explanation"] = xai_explanations
        return df