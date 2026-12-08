import io
import time
from typing import Any, Dict, List
import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, rdpcap
from modules.anomaly_detection import AnomalyDetector
from modules.feature_extraction import FeatureExtractor
from modules.prediction import TrafficPredictor
from modules.threat_detection import ThreatDetector
from modules.vpn_analysis import VPNAnalyzer


class PcapForensicAnalyzer:
    """Wireshark / ISCX .pcap கோப்புகளை நேரடியாகப் படித்து AI பகுப்பாய்வு செய்யும் வகுப்பு."""

    def analyze_pcap_bytes(self, file_bytes: bytes, max_packets: int = 2000) -> pd.DataFrame:
        packets_raw = rdpcap(io.BytesIO(file_bytes), count=max_packets)
        extracted: List[Dict[str, Any]] = []

        for pkt in packets_raw:
            if not pkt.haslayer(IP):
                continue
            ip_layer = pkt[IP]
            src_port, dst_port, proto = 0, 0, "OTHER"
            if pkt.haslayer(TCP):
                src_port, dst_port, proto = int(pkt[TCP].sport), int(pkt[TCP].dport), "TCP"
            elif pkt.haslayer(UDP):
                src_port, dst_port, proto = int(pkt[UDP].sport), int(pkt[UDP].dport), "UDP"
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            pkt_time = float(getattr(pkt, "time", time.time()))
            extracted.append(
                {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(pkt_time)),
                    "epoch_time": pkt_time,
                    "src_ip": str(ip_layer.src),
                    "dst_ip": str(ip_layer.dst),
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": proto,
                    "packet_size": int(len(pkt)),
                    "source_mode": "PCAP_FORENSIC",
                }
            )

        flows_df = FeatureExtractor().extract_flows(extracted)
        if flows_df.empty:
            return flows_df

        flows_df = VPNAnalyzer().analyze_dataframe(flows_df)
        flows_df = TrafficPredictor().predict_dataframe(flows_df)
        flows_df = AnomalyDetector().detect_dataframe(flows_df)
        flows_df = ThreatDetector().evaluate_dataframe(flows_df)
        return flows_df