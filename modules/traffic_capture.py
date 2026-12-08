from datetime import datetime
import random
import time
from typing import Any, Dict, List, Optional
from scapy.all import IP, TCP, UDP, ICMP, conf, sniff
from config.settings import DEFAULT_PACKET_COUNT


class TrafficCollector:
    """Scapy + Npcap பயன்படுத்தி Windows Network Interfaces-இல் நேரடி பாக்கெட் Metadata சேகரிக்கும் வகுப்பு."""

    def __init__(self, iface: Optional[str] = None) -> None:
        self.iface = iface if (iface and iface != "Auto (Default Active Interface)") else None

    def get_available_interfaces(self) -> List[Dict[str, str]]:
        """Windows 11-இல் உள்ள Network Adapters பட்டியலை தெளிவான பெயருடன் தருகிறது."""
        interfaces: List[Dict[str, str]] = [
            {"label": "Auto (Default Active Interface)", "value": ""}
        ]
        try:
            for iface_obj in conf.ifaces.values():
                name = str(getattr(iface_obj, "name", "") or "")
                desc = str(getattr(iface_obj, "description", "") or name)
                ip_addr = str(getattr(iface_obj, "ip", "") or "")
                if not name:
                    continue
                # Loopback அல்லாத மற்றும் IP கொண்ட அல்லது முக்கிய adapter-களை முதலில் காட்டுதல்
                ip_tag = f" [{ip_addr}]" if ip_addr and ip_addr != "0.0.0.0" else ""
                label = f"{name}{ip_tag} ({desc[:36]})"
                interfaces.append({"label": label, "value": name})
        except Exception:
            pass
        return interfaces

    def _protocol_name(self, pkt: Any) -> str:
        if pkt.haslayer(TCP):
            return "TCP"
        if pkt.haslayer(UDP):
            return "UDP"
        if pkt.haslayer(ICMP):
            return "ICMP"
        return "OTHER"

    def _extract_packet_metadata(self, pkt: Any) -> Optional[Dict[str, Any]]:
        """Payload படிக்காமல் observable metadata மட்டும் எடுக்கிறது."""
        if not pkt.haslayer(IP):
            return None

        ip_layer = pkt[IP]
        src_port = 0
        dst_port = 0

        if pkt.haslayer(TCP):
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)

        pkt_time = getattr(pkt, "time", time.time())
        ts_str = datetime.fromtimestamp(float(pkt_time)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

        return {
            "timestamp": ts_str,
            "epoch_time": float(pkt_time),
            "src_ip": str(ip_layer.src),
            "dst_ip": str(ip_layer.dst),
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": self._protocol_name(pkt),
            "packet_size": int(len(pkt)),
            "source_mode": "LIVE_NPCAP",
        }

    def generate_sample_packets(self, count: int = 20) -> List[Dict[str, Any]]:
        """Offline/Sandbox சோதனைக்கான மாதிரி Metadata பாக்கெட்டுகளை உருவாக்குகிறது."""
        samples: List[Dict[str, Any]] = []
        base_time = time.time()
        profiles = [
            ("192.168.1.15", "172.67.10.20", 51422, 1194, "UDP", 920),
            ("192.168.1.15", "142.250.190.78", 52310, 443, "TCP", 1350),
            ("192.168.1.15", "8.8.8.8", 54100, 53, "UDP", 84),
            ("192.168.1.15", "198.51.100.42", 49800, 51820, "UDP", 148),
        ]
        for i in range(max(1, count)):
            src_ip, dst_ip, sp, dp, proto, base_sz = random.choice(profiles)
            t = base_time + (i * random.uniform(0.02, 0.35))
            samples.append(
                {
                    "timestamp": datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                    "epoch_time": t,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": sp + (i % 10),
                    "dst_port": dp,
                    "protocol": proto,
                    "packet_size": max(40, base_sz + random.randint(-120, 120)),
                    "source_mode": "SYNTHETIC_FALLBACK",
                }
            )
        return samples

    def capture_packets(
        self,
        packet_count: int = DEFAULT_PACKET_COUNT,
        timeout: int = 5,
        allow_fallback: bool = False,
    ) -> List[Dict[str, Any]]:
        """தேர்ந்தெடுக்கப்பட்ட Network Interface-இல் நேரடி பாக்கெட்டுகளைப் பிடிக்கிறது."""
        collected: List[Dict[str, Any]] = []

        def _on_packet(pkt: Any) -> None:
            if len(collected) >= packet_count:
                return
            meta = self._extract_packet_metadata(pkt)
            if meta is not None:
                collected.append(meta)

        try:
            sniff_kwargs: Dict[str, Any] = {
                "prn": _on_packet,
                "count": packet_count,
                "timeout": timeout,
                "store": False,
            }
            if self.iface:
                sniff_kwargs["iface"] = self.iface
            sniff(**sniff_kwargs)
        except Exception:
            collected = []

        if not collected and allow_fallback:
            return self.generate_sample_packets(count=min(packet_count, 20))

        return collected