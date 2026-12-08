from pathlib import Path

# முதன்மைத் திட்டக் கோப்புறை (Project Root)
BASE_DIR = Path(__file__).resolve().parent.parent

# துணைக் கோப்புறைகள்
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
DB_PATH = DATA_DIR / "traffic_monitor.db"

MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

# மாதிரி (Model) கோப்புப் பாதைகள்
CLASSIFIER_MODEL_PATH = MODELS_DIR / "traffic_classifier.joblib"
ANOMALY_MODEL_PATH = MODELS_DIR / "anomaly_detector.joblib"
METRICS_JSON_PATH = MODELS_DIR / "model_metrics.json"

# நெட்வொர்க் & AI அமைப்புகள்
DEFAULT_PACKET_COUNT = 50
DEFAULT_FLOW_TIMEOUT = 10.0  # வினாடிகள்

# பொதுவான VPN Ports (மற்றும் Encrypted Tunnel Ports)
KNOWN_VPN_PORTS = {500, 1194, 1701, 1723, 4500, 51820, 443, 8443}

# Anomaly & Alert வரம்புகள் (Thresholds)
ANOMALY_CONTAMINATION = 0.08  # 8% அசாதாரண பாங்குகள்
HIGH_RISK_PACKET_RATE = 250.0  # ஒரு வினாடிக்கு அதிக பாக்கெட் விகிதம்

# Traffic வகைகள் (Categories)
TRAFFIC_CATEGORIES = [
    "Browsing",
    "Streaming",
    "Chat",
    "VoIP",
    "File Transfer",
]

# தேவையான அனைத்துக் கோப்புறைகளையும் தானாக உருவாக்கும் உதவிச் செயலி
for folder in [
    RAW_DATA_DIR,
    PROCESSED_DATA_DIR,
    DB_PATH.parent,
    MODELS_DIR,
    REPORTS_DIR,
    LOGS_DIR,
]:
    folder.mkdir(parents=True, exist_ok=True)