import threading
import time
from typing import Any, Dict, List, Optional
from scapy.all import IP, TCP, UDP, ICMP, AsyncSniffer
from modules.alert_manager import AlertManager
from modules.anomaly_detection import AnomalyDetector
from modules.database import DatabaseManager
from modules.feature_extraction import FeatureExtractor
from modules.prediction import TrafficPredictor
from modules.threat_detection import ThreatDetector
from modules.vpn_analysis import VPNAnalyzer


class RealTimePacketEngine:
    """பின்னணியில் தொடர்ச்சியாக Real-Time பாக்கெட்டுகளைப் பிடித்து AI ஆய்வு செய்யும் இயந்திரம்."""

    def __init__(self) -> None:
        self._sniffer: Optional[AsyncSniffer] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._buffer: List[Dict[str, Any]] = []
        self._running = False
        self.iface: Optional[str] = None
        self.total_live_packets = 0
        self.last_batch_info = "Engine Ready"

    def is_running(self) -> bool:
        return self._running

    def _packet_callback(self, pkt: Any) -> None:
        if not pkt.haslayer(IP):
            return
        ip_layer = pkt[IP]
        src_port, dst_port, proto = 0, 0, "OTHER"
        if pkt.haslayer(TCP):
            src_port, dst_port, proto = int(pkt[TCP].sport), int(pkt[TCP].dport), "TCP"
        elif pkt.haslayer(UDP):
            src_port, dst_port, proto = int(pkt[UDP].sport), int(pkt[UDP].dport), "UDP"
        elif pkt.haslayer(ICMP):
            proto = "ICMP"

        now_ts = time.time()
        meta = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now_ts)),
            "epoch_time": float(now_ts),
            "src_ip": str(ip_layer.src),
            "dst_ip": str(ip_layer.dst),
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "packet_size": int(len(pkt)),
            "source_mode": "TRUE_REALTIME_STREAM",
        }
        with self._lock:
            self._buffer.append(meta)
            self.total_live_packets += 1

    def process_packet_batch(self, batch: List[Dict[str, Any]]) -> Dict[str, int]:
        """பாக்கெட் தொகுப்பை முழு AI + XAI + Threat Pipeline வழியாகச் செலுத்துகிறது."""
        if not batch:
            return {"flows": 0, "alerts": 0}

        db = DatabaseManager()
        extractor = FeatureExtractor()
        vpn_analyzer = VPNAnalyzer()
        predictor = TrafficPredictor()
        anomaly_detector = AnomalyDetector()
        threat_detector = ThreatDetector()
        alert_manager = AlertManager(db_manager=db)

        flows_df = extractor.extract_flows(batch)
        if flows_df.empty:
            return {"flows": 0, "alerts": 0}

        flows_df = vpn_analyzer.analyze_dataframe(flows_df)
        flows_df = predictor.predict_dataframe(flows_df)
        flows_df = anomaly_detector.detect_dataframe(flows_df)
        flows_df = threat_detector.evaluate_dataframe(flows_df)

        for _, row in flows_df.iterrows():
            db.insert_traffic_flow(row.to_dict())

        alerts = alert_manager.process_flows_and_generate_alerts(flows_df)
        self.last_batch_info = (
            f"Live Batch: {len(batch)} pkts -> {len(flows_df)} flows | Alerts: {len(alerts)}"
        )
        return {"flows": len(flows_df), "alerts": len(alerts)}

    def inject_attack_simulation(self, attack_mode: str = "C2_BEACON") -> Dict[str, int]:
        """Demo-வின்போது பல C2 சர்வர்கள் அல்லது Volumetric Burst தாக்குதலைச் சோதிக்கிறது."""
        now_ts = time.time()
        sim_packets: List[Dict[str, Any]] = []

        if attack_mode == "C2_BEACON":
            # 3 வெவ்வேறு C2 சர்வர்கள் / VPN Tunnels வழியாகச் செல்லும் Beaconing சிக்னல்கள்
            c2_targets = [
                ("192.168.1.105", "185.220.101.44", 54321, 51820, 0.25, 128),
                ("192.168.1.108", "91.132.147.22", 55102, 1194, 0.40, 164),
                ("192.168.1.112", "104.244.76.13", 56210, 443, 0.30, 140),
            ]
            for src_ip, dst_ip, sp, dp, interval, pkt_sz in c2_targets:
                for i in range(12):
                    t = now_ts + (i * interval)
                    sim_packets.append(
                        {
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)),
                            "epoch_time": t,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": sp,
                            "dst_port": dp,
                            "protocol": "UDP",
                            "packet_size": pkt_sz,
                            "source_mode": "ATTACK_SIMULATION",
                        }
                    )
        else:
            # 2 வெவ்வேறு VPN Tunnel Endpoints-க்கு அதிவேக Volumetric Burst / DDoS Flood
            burst_targets = [
                ("192.168.1.105", "45.33.32.156", 60110, 1194, 0.002, 1460),
                ("192.168.1.110", "198.51.100.88", 61220, 51820, 0.0025, 1420),
            ]
            for src_ip, dst_ip, sp, dp, interval, pkt_sz in burst_targets:
                for i in range(40):
                    t = now_ts + (i * interval)
                    sim_packets.append(
                        {
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)),
                            "epoch_time": t,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": sp,
                            "dst_port": dp,
                            "protocol": "UDP",
                            "packet_size": pkt_sz,
                            "source_mode": "ATTACK_SIMULATION",
                        }
                    )

        self.total_live_packets += len(sim_packets)
        return self.process_packet_batch(sim_packets)

    def _process_loop(self) -> None:
        while self._running:
            time.sleep(2.0)
            with self._lock:
                if not self._buffer:
                    continue
                batch = list(self._buffer)
                self._buffer.clear()
            self.process_packet_batch(batch)

    def start(self, iface: Optional[str] = None) -> None:
        if self._running:
            return
        self.iface = iface if iface else None
        self._running = True
        sniff_kwargs: Dict[str, Any] = {"prn": self._packet_callback, "store": False}
        if self.iface:
            sniff_kwargs["iface"] = self.iface

        self._sniffer = AsyncSniffer(**sniff_kwargs)
        self._sniffer.start()

        self._worker_thread = threading.Thread(target=self._process_loop, daemon=True)
        self._worker_thread.start()

    def stop(self) -> None:
        self._running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None