import math
from typing import Dict, List
import pandas as pd
from config.settings import KNOWN_VPN_PORTS


class VPNAnalyzer:
    """Payload Decrypt செய்யாமல் Entropy & Protocol Fingerprinting மூலம் VPN ஆய்வு செய்யும் வகுப்பு."""

    VPN_SIGNATURES: Dict[int, str] = {
        51820: "WireGuard VPN Tunnel",
        1194: "OpenVPN Tunnel",
        500: "IPSec IKEv2 Tunnel",
        4500: "IPSec NAT-T Tunnel",
        1701: "L2TP VPN Tunnel",
        1723: "PPTP VPN Tunnel",
        443: "TLS/SSL Encrypted Tunnel (HTTPS/SSTP)",
        8443: "Alt-HTTPS / SSL VPN Tunnel",
    }

    def _calculate_flow_entropy(self, mean_pkt_size: float, std_pkt_size: float, mean_iat: float) -> float:
        """Packet size மற்றும் IAT மாறுபாட்டிலிருந்து Shannon-inspired Entropy மதிப்பைக் கணக்கிடுகிறது."""
        values = [max(mean_pkt_size, 1.0), max(std_pkt_size, 1.0), max(mean_iat * 1000.0, 1.0)]
        total = sum(values)
        probs = [v / total for v in values]
        entropy = -sum(p * math.log2(p) for p in probs if p > 0)
        return round(min(entropy / 1.585, 1.0), 3)

    def analyze_dataframe(self, flows_df: pd.DataFrame) -> pd.DataFrame:
        """Flows DataFrame-இல் VPN Signature, Entropy மற்றும் Confidence சேர்க்கிறது."""
        if flows_df is None or flows_df.empty:
            return flows_df

        df = flows_df.copy()
        is_vpn_list: List[int] = []
        confidence_list: List[float] = []
        indicator_list: List[str] = []
        entropy_list: List[float] = []

        for _, row in df.iterrows():
            src_port = int(row.get("src_port", 0) or 0)
            dst_port = int(row.get("dst_port", 0) or 0)
            protocol = str(row.get("protocol", "OTHER")).upper()
            mean_pkt_size = float(row.get("mean_packet_size", row.get("total_bytes", 0)) or 0.0)
            std_pkt_size = float(row.get("std_packet_size", 0.0) or 0.0)
            mean_iat = float(row.get("mean_iat", 0.0) or 0.0)
            pkt_count = int(row.get("packet_count", 1) or 1)

            entropy = self._calculate_flow_entropy(mean_pkt_size, std_pkt_size, mean_iat)
            entropy_list.append(entropy)

            score = 0.05
            reasons: List[str] = []

            matched_port = dst_port if dst_port in self.VPN_SIGNATURES else (
                src_port if src_port in self.VPN_SIGNATURES else None
            )

            if matched_port in {500, 1194, 1701, 1723, 4500, 51820}:
                score += 0.68
                reasons.append(self.VPN_SIGNATURES[matched_port])
            elif matched_port in KNOWN_VPN_PORTS:
                score += 0.32
                reasons.append(self.VPN_SIGNATURES[matched_port])

            if protocol == "UDP" and mean_pkt_size >= 80:
                score += 0.16
                reasons.append("UDP Encapsulation")

            if entropy >= 0.55 and pkt_count >= 3:
                score += 0.12
                reasons.append(f"High Flow Entropy ({entropy})")

            confidence = round(min(score, 0.99), 2)
            is_vpn = 1 if confidence >= 0.55 else 0

            if not reasons:
                reasons.append("Standard Non-VPN Flow")

            is_vpn_list.append(is_vpn)
            confidence_list.append(confidence)
            indicator_list.append(" | ".join(reasons))

        df["is_vpn"] = is_vpn_list
        df["vpn_confidence"] = confidence_list
        df["vpn_indicator"] = indicator_list
        df["flow_entropy"] = entropy_list
        return df

    def get_limitations_note(self) -> Dict[str, str]:
        return {
            "no_decryption": "Payload decrypt செய்யப்படவில்லை; உள்ளடக்கத்தை அறிய முடியாது.",
            "port_obfuscation": "Custom அல்லது obfuscated ports பயன்படுத்தும் VPN-களை metadata மட்டும் வைத்து 100% உறுதியாகக் கண்டறிய முடியாது.",
            "encryption_not_malicious": "VPN/Encryption பயன்படுத்துவது தனியுரிமைப் பாதுகாப்பு; அது தானாகவே cyber attack அல்ல.",
        }