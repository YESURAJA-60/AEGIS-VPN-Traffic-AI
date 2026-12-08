# AI-POWERED VPN ENCRYPTED TRAFFIC CLASSIFICATION AND INTELLIGENT THREAT DETECTION WITH REAL-TIME MONITORING DASHBOARD

**Submitted in partial fulfillment of the requirements for the award of the degree of**  
**BACHELOR OF ENGINEERING / TECHNOLOGY IN INFORMATION TECHNOLOGY / COMPUTER SCIENCE**

---

## ABSTRACT

Virtual Private Networks (VPNs) are widely adopted across enterprise and personal environments to safeguard user privacy and confidentiality through strong cryptographic tunneling protocols such as OpenVPN, WireGuard, and IPSec. While encryption protects legitimate communications against eavesdropping, it simultaneously blinds traditional signature-based Deep Packet Inspection (DPI) firewalls, creating visibility gaps for network administrators and Security Operations Centers (SOCs). 

This project, **AEGIS-VPN**, presents an AI-powered, zero-decryption network telemetry framework capable of classifying encrypted VPN traffic and detecting anomalous or suspicious behavioral patterns in real time. Rather than attempting to decrypt packet payloads—which is computationally infeasible and violates user privacy—the system extracts observable flow-level metadata using **Npcap** and **Scapy**, including packet length distributions, flow duration, inter-arrival time (IAT) rhythms, transport protocols, and Shannon flow entropy. A comparative supervised Machine Learning pipeline evaluating **Random Forest (88.89% accuracy)** and **XGBoost (90.87% accuracy)** categorizes encrypted traffic into five functional classes (*Browsing, Streaming, Chat, VoIP, and File Transfer*). Concurrently, an unsupervised **Isolation Forest** detector identifies statistical outliers and potential high-rate anomalies without conflating routine encryption with malicious intent. All telemetry, security alerts, model benchmarks, and exportable audit reports are integrated into an interactive dark-themed SOC dashboard built with **Streamlit**, **Plotly**, and **SQLite**.

---

## CHAPTER 1: INTRODUCTION

### 1.1 Background
Modern internet traffic is predominantly encrypted using Transport Layer Security (TLS 1.3) and VPN tunneling protocols. Although encryption preserves data integrity and privacy, network operators still require coarse-grained visibility to manage Quality of Service (QoS), enforce bandwidth policies, and detect command-and-control (C2) beaconing or abnormal data exfiltration.

### 1.2 Problem Statement
1. **Failure of Deep Packet Inspection (DPI):** Payload encryption renders traditional pattern-matching signatures ineffective.
2. **Privacy & Legal Constraints:** Decrypting user traffic via man-in-the-middle proxies compromises privacy and violates compliance standards.
3. **False Equivalence Between Encryption and Malice:** Legacy heuristics often flag any encrypted tunnel as suspicious, generating excessive false positives.
4. **Lack of Real-Time Modular Visibility:** Academic prototypes frequently operate only on static offline CSV files rather than capturing live host network interfaces.

### 1.3 Objectives
- Collect observable IP packet metadata in real time on Windows 11 without inspecting or decrypting payloads.
- Engineer flow-level statistical features, including flow duration, inter-arrival time (IAT), packet byte statistics, and Shannon flow entropy.
- Identify VPN/encrypted tunnel characteristics while explicitly maintaining ethical boundaries.
- Train and benchmark **Random Forest** and **XGBoost** classifiers for multi-class application categorization, alongside **Isolation Forest** for unsupervised behavioral anomaly detection.
- Deliver an interactive 6-tab real-time SOC dashboard with persistent SQLite logging and downloadable CSV/HTML audit reports.

---

## CHAPTER 2: SYSTEM ARCHITECTURE & METHODOLOGY

### 2.1 Modular Architecture
The system is structured into decoupled Python modules to support maintainability and future extensibility:
- `config/settings.py`: Centralized parameters, monitored VPN ports (`500, 1194, 1701, 1723, 4500, 51820, 443, 8443`), and threshold constants.
- `modules/traffic_capture.py` & `modules/realtime_engine.py`: Continuous background packet capture using Scapy `AsyncSniffer` and Npcap 1.90.
- `modules/feature_extraction.py`: Aggregates raw packets into bidirectional/unidirectional 5-tuple flows and computes 11 numerical features.
- `modules/vpn_analysis.py`: Evaluates port signatures, UDP encapsulation, and Shannon flow entropy (`flow_entropy`).
- `modules/train_model.py`: Stratified 80/20 train-test splitting, model training, serialization via `Joblib`, and JSON metric logging.
- `modules/prediction.py`, `modules/anomaly_detection.py`, `modules/threat_detection.py`, `modules/alert_manager.py`: Real-time inference, anomaly scoring, severity triage (`LOW`, `MEDIUM`, `HIGH`), and automated alert generation.
- `modules/database.py` & `modules/report_generator.py`: SQLite storage (`traffic_monitor.db`) and automated CSV/HTML compliance reporting.
- `dashboard/main_dashboard.py` & `dashboard/ui_sections.py`: Real-time SOC user interface.

### 2.2 System Workflow Diagram
```text
[Windows 11 NIC / Wi-Fi / VPN Adapter (Npcap 1.90)]
                       │
                       ▼ (Observable Metadata Only: IP, Port, Proto, Size, Time)
        [Module 1: Continuous Packet Sniffer Engine]
                       │
                       ▼ (5-Tuple Flow Aggregation)
        [Module 2: Flow Feature Extractor (11 Features)]
                       │
                       ▼ (Entropy & Protocol Fingerprinting)
        [Module 3: Zero-Decryption VPN Analyzer]
               ┌───────┴───────┐
               ▼               ▼
[Module 4: XGBoost / RF]   [Module 5: Isolation Forest]
 (5 Traffic Categories)     (Behavioral Anomaly Score)
               └───────┬───────┘
                       ▼
[Module 6: Threat Triage & SQLite Alert Manager]
                       │
          ┌────────────┴────────────┐
          ▼                         ▼
[Module 7: AEGIS-VPN SOC UI]  [Module 8: CSV/HTML Reports]