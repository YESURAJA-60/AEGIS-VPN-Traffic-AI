import hashlib
import ipaddress
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import pandas as pd
from config.settings import REPORTS_DIR


class AdvancedCyberIntelEngine:
    """
    1. Cryptographic Handshake & JA3-Style Structural Fingerprinting (Zero Decryption)
    2. Endpoint Infrastructure & Network Zone Attribution
    3. Upload/Download Asymmetry & Data Exfiltration Risk Analysis
    4. Active IP Quarantine Tagging & Automated Incident Forensic Bundle Generator
    """

    def compute_ja3_like_hash(self, src_port: int, dst_port: int, protocol: str, mean_pkt_size: float) -> str:
        raw_sig = f"{protocol}:{dst_port}:{int(mean_pkt_size // 50) * 50}:{src_port % 100}"
        return hashlib.md5(raw_sig.encode("utf-8")).hexdigest()[:12].upper()

    def classify_endpoint_zone(self, dst_ip: str, dst_port: int) -> str:
        try:
            ip_obj = ipaddress.ip_address(dst_ip)
            if ip_obj.is_private or ip_obj.is_loopback:
                return "Internal LAN / Localhost"
            if ip_obj.is_multicast:
                return "Multicast / Broadcast"
        except ValueError:
            return "Unknown Endpoint"

        if dst_ip.startswith(("142.250.", "172.217.", "216.58.")):
            return "Google / YouTube Cloud CDN"
        if dst_ip.startswith(("104.16.", "104.17.", "1.1.1.", "172.64.")):
            return "Cloudflare Edge / WARP"
        if dst_ip.startswith(("13.", "52.", "54.", "3.")):
            return "AWS Cloud Infrastructure"
        if dst_ip.startswith(("20.", "40.", "104.40.")):
            return "Microsoft Azure Cloud"
        if dst_port in {51820, 1194, 500, 4500}:
            return "External VPN Gateway Node"
        return "Public Internet Endpoint"

    def analyze_advanced_telemetry(
        self, flows_df: pd.DataFrame, quarantined_ips: Optional[Set[str]] = None
    ) -> pd.DataFrame:
        if flows_df is None or flows_df.empty:
            return flows_df

        blocked_set = quarantined_ips or set()
        df = flows_df.copy()
        ja3_hashes: List[str] = []
        tls_profiles: List[str] = []
        exfil_risks: List[str] = []
        endpoint_zones: List[str] = []
        policy_states: List[str] = []

        fanout_map = df.groupby("src_ip")["dst_ip"].nunique().to_dict() if "src_ip" in df.columns else {}

        for _, row in df.iterrows():
            src_ip = str(row.get("src_ip", "0.0.0.0"))
            dst_ip = str(row.get("dst_ip", "0.0.0.0"))
            src_port = int(row.get("src_port", 0) or 0)
            dst_port = int(row.get("dst_port", 0) or 0)
            proto = str(row.get("protocol", "OTHER")).upper()
            total_bytes = float(row.get("total_bytes", 0) or 0.0)
            pkt_cnt = int(row.get("packet_count", 1) or 1)
            mean_sz = total_bytes / max(pkt_cnt, 1)
            duration = float(row.get("flow_duration", 0.01) or 0.01)

            fp_hash = self.compute_ja3_like_hash(src_port, dst_port, proto, mean_sz)
            ja3_hashes.append(f"JA3S-{fp_hash}")
            endpoint_zones.append(self.classify_endpoint_zone(dst_ip, dst_port))

            if dst_ip in blocked_set or src_ip in blocked_set:
                policy_states.append("QUARANTINED")
            else:
                policy_states.append("MONITORED")

            if dst_port == 51820 and proto == "UDP":
                tls_profiles.append("ChaCha20-Poly1305 (WireGuard)")
            elif dst_port == 1194:
                tls_profiles.append("AES-256-GCM (OpenVPN Tunnel)")
            elif dst_port in {500, 4500}:
                tls_profiles.append("IKEv2 / ESP IPSec Tunnel")
            elif dst_port in {443, 8443}:
                tls_profiles.append("TLS 1.3 / QUIC Encrypted")
            elif dst_port == 53:
                tls_profiles.append("DNS Resolution")
            else:
                tls_profiles.append(f"Standard {proto}")

            bps = total_bytes / max(duration, 0.001)
            fanout = fanout_map.get(src_ip, 1)
            if bps > 180000 and mean_sz > 1100:
                exfil_risks.append("HIGH (Bulk Transfer)")
            elif fanout >= 8:
                exfil_risks.append(f"ELEVATED (Fan-Out: {fanout})")
            else:
                exfil_risks.append("NORMAL")

        df["crypto_fingerprint"] = ja3_hashes
        df["cipher_profile"] = tls_profiles
        df["endpoint_zone"] = endpoint_zones
        df["exfiltration_risk"] = exfil_risks
        df["policy_status"] = policy_states
        return df

    def export_forensic_incident_bundle(self, row_dict: Dict[str, Any]) -> Path:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = REPORTS_DIR / f"forensic_incident_{stamp}.json"

        evidence = {
            "report_type": "AEGIS Automated Incident Forensic Package",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "privacy_compliance": "Zero-Decryption Metadata Audit Only",
            "incident_telemetry": {k: str(v) for k, v in row_dict.items()},
        }
        out_path.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        return out_path