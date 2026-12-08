from typing import List
import joblib
import numpy as np
import pandas as pd
from config.settings import ANOMALY_MODEL_PATH
from modules.feature_extraction import FeatureExtractor


class AnomalyDetector:
    """Isolation Forest மூலம் அசாதாரண நெட்வொர்க் நடத்தைகளைக் கண்டறியும் வகுப்பு."""

    def __init__(self, model_path: str = str(ANOMALY_MODEL_PATH)) -> None:
        self.model_path = str(model_path)
        self.bundle = None
        self._load_model()

    def _load_model(self) -> None:
        try:
            self.bundle = joblib.load(self.model_path)
        except Exception:
            self.bundle = None

    def detect_dataframe(self, flows_df: pd.DataFrame) -> pd.DataFrame:
        """Flows DataFrame-க்கு is_anomaly (0/1) மற்றும் anomaly_score சேர்க்கிறது."""
        if flows_df is None or flows_df.empty:
            return flows_df

        df = flows_df.copy()
        if self.bundle is None:
            self._load_model()

        if self.bundle is None:
            df["is_anomaly"] = 0
            df["anomaly_score"] = 0.0
            return df

        model = self.bundle["model"]
        feat_cols: List[str] = list(self.bundle.get("feature_columns", FeatureExtractor.FEATURE_COLUMNS))

        X = pd.DataFrame(index=df.index)
        for col in feat_cols:
            X[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0) if col in df.columns else 0.0

        # Isolation Forest: -1 = anomaly, 1 = normal
        raw_preds = model.predict(X)
        # decision_function: குறைந்த மதிப்பு = அதிக அசாதாரணத் தன்மை
        raw_scores = model.decision_function(X)

        is_anomaly_list: List[int] = []
        score_list: List[float] = []

        for pred, raw_s in zip(raw_preds, raw_scores):
            anom = 1 if int(pred) == -1 else 0
            # 0.0 (normal) முதல் 1.0 (high anomaly) வரை எளிமையான risk score
            norm_score = float(np.clip(0.5 - float(raw_s), 0.0, 1.0))
            is_anomaly_list.append(anom)
            score_list.append(round(norm_score, 3))

        df["is_anomaly"] = is_anomaly_list
        df["anomaly_score"] = score_list
        return df