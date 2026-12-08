from typing import List
import joblib
import numpy as np
import pandas as pd
from config.settings import CLASSIFIER_MODEL_PATH, TRAFFIC_CATEGORIES
from modules.feature_extraction import FeatureExtractor


class TrafficPredictor:
    """பயிற்சி பெற்ற Classification மாதிரி மூலம் Traffic வகைகளைக் கணிக்கும் வகுப்பு."""

    def __init__(self, model_path: str = str(CLASSIFIER_MODEL_PATH)) -> None:
        self.model_path = str(model_path)
        self.bundle = None
        self._load_model()

    def _load_model(self) -> None:
        try:
            self.bundle = joblib.load(self.model_path)
        except Exception:
            self.bundle = None

    def predict_dataframe(self, flows_df: pd.DataFrame) -> pd.DataFrame:
        """Flows DataFrame-க்கு predicted_category மற்றும் category_confidence சேர்க்கிறது."""
        if flows_df is None or flows_df.empty:
            return flows_df

        df = flows_df.copy()
        if self.bundle is None:
            self._load_model()

        if self.bundle is None:
            df["predicted_category"] = TRAFFIC_CATEGORIES[0]
            df["category_confidence"] = 0.50
            df["classifier_model"] = "FallbackRule"
            return df

        model = self.bundle["model"]
        classes: List[str] = list(self.bundle.get("classes", TRAFFIC_CATEGORIES))
        feat_cols: List[str] = list(self.bundle.get("feature_columns", FeatureExtractor.FEATURE_COLUMNS))

        X = pd.DataFrame(index=df.index)
        for col in feat_cols:
            X[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0) if col in df.columns else 0.0

        pred_indices = model.predict(X)
        pred_labels: List[str] = []
        confidences: List[float] = []

        has_proba = hasattr(model, "predict_proba")
        probas = model.predict_proba(X) if has_proba else None

        for i, idx in enumerate(pred_indices):
            idx_int = int(idx)
            label = classes[idx_int] if 0 <= idx_int < len(classes) else str(idx)
            pred_labels.append(label)

            if probas is not None and 0 <= idx_int < probas.shape[1]:
                conf = float(np.max(probas[i]))
            else:
                conf = 0.80
            confidences.append(round(conf, 3))

        df["predicted_category"] = pred_labels
        df["category_confidence"] = confidences
        df["classifier_model"] = str(self.bundle.get("model_name", "ML Classifier"))
        return df