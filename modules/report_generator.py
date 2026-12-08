import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict
import pandas as pd
from config.settings import METRICS_JSON_PATH, REPORTS_DIR


class ReportGenerator:
    """Traffic Analytics, Alerts மற்றும் Model Evaluation அறிக்கைகளை உருவாக்கும் வகுப்பு."""

    def __init__(self, reports_dir: Path = REPORTS_DIR) -> None:
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def load_metrics(self) -> Dict[str, Any]:
        """சேமிக்கப்பட்ட model_metrics.json கோப்பைப் படிக்கிறது."""
        if not METRICS_JSON_PATH.exists():
            return {}
        try:
            with open(METRICS_JSON_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def export_flows_csv(self, flows_df: pd.DataFrame) -> Path:
        """Flows தரவை CSV அறிக்கையாக reports கோப்புறையில் சேமிக்கிறது."""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = self.reports_dir / f"vpn_traffic_report_{stamp}.csv"
        safe_df = flows_df if flows_df is not None else pd.DataFrame()
        safe_df.to_csv(out_path, index=False)
        return out_path

    def export_summary_html(self, flows_df: pd.DataFrame, alerts_df: pd.DataFrame) -> Path:
        """Executive Summary & Model Evaluation HTML அறிக்கையை உருவாக்குகிறது."""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = self.reports_dir / f"security_summary_{stamp}.html"

        total_flows = 0 if flows_df is None else len(flows_df)
        vpn_flows = 0 if (flows_df is None or flows_df.empty or "is_vpn" not in flows_df.columns) else int(flows_df["is_vpn"].sum())
        anom_flows = 0 if (flows_df is None or flows_df.empty or "is_anomaly" not in flows_df.columns) else int(flows_df["is_anomaly"].sum())
        total_alerts = 0 if alerts_df is None else len(alerts_df)
        metrics = self.load_metrics()

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>VPN Traffic AI - Security & Evaluation Report</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #0b1120; color: #e2e8f0; padding: 24px; }}
  h1, h2 {{ color: #38bdf8; }}
  .card {{ background: #1e293b; padding: 16px; border-radius: 8px; margin-bottom: 16px; }}
  pre {{ background: #0f172a; padding: 12px; border-radius: 6px; overflow-x: auto; }}
</style>
</head>
<body>
  <h1>AI-Powered VPN Encrypted Traffic Classification & Threat Detection Report</h1>
  <p>Generated on: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
  <div class="card">
    <h2>Traffic & Alert Summary</h2>
    <ul>
      <li>Total Analyzed Flows: <strong>{total_flows}</strong></li>
      <li>VPN/Encrypted Flagged Flows: <strong>{vpn_flows}</strong></li>
      <li>Anomalous Flows: <strong>{anom_flows}</strong></li>
      <li>Total Recorded Alerts: <strong>{total_alerts}</strong></li>
    </ul>
  </div>
  <div class="card">
    <h2>Model Evaluation & Notes</h2>
    <pre>{json.dumps(metrics, indent=2)}</pre>
  </div>
</body>
</html>"""
        out_path.write_text(html_content, encoding="utf-8")
        return out_path