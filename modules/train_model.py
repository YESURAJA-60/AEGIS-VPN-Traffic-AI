import json
from typing import Any, Dict, Tuple
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import (
    ExtraTreesClassifier,
    IsolationForest,
    RandomForestClassifier,
    VotingClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, RobustScaler
from xgboost import XGBClassifier
from config.settings import (
    ANOMALY_CONTAMINATION,
    ANOMALY_MODEL_PATH,
    CLASSIFIER_MODEL_PATH,
    METRICS_JSON_PATH,
    PROCESSED_DATA_DIR,
    TRAFFIC_CATEGORIES,
)
from modules.feature_extraction import FeatureExtractor


class ModelTrainer:
    """5-Fold CV, RobustScaler, Soft-Voting Ensemble (RF + XGB + ExtraTrees) & Isolation Forest பயிற்சி வகுப்பு."""

    def __init__(self, random_state: int = 42) -> None:
        self.random_state = random_state
        self.feature_cols = FeatureExtractor.FEATURE_COLUMNS

    def generate_training_dataset(self, samples_per_class: int = 300) -> pd.DataFrame:
        """
        சோதனைக்கான Labelled Flow Feature Dataset உருவாக்குகிறது.
        குறிப்பு: இது Lab/Prototype simulation dataset; நிஜ உலக ISCX VPN-nonVPN போன்ற
        dataset-ஐயும் இதே feature columns வடிவத்தில் train_all(df=...) மூலம் பயன்படுத்தலாம்.
        """
        rng = np.random.default_rng(self.random_state)
        rows = []

        profiles: Dict[str, Dict[str, Tuple[float, float]]] = {
            "Browsing": {
                "src_port": (49152, 65535),
                "dst_port": (443, 443),
                "packet_count": (6, 35),
                "mean_pkt_size": (220, 750),
                "flow_duration": (0.4, 6.0),
                "mean_iat": (0.05, 0.65),
            },
            "Streaming": {
                "src_port": (49152, 65535),
                "dst_port": (443, 1194),
                "packet_count": (80, 350),
                "mean_pkt_size": (850, 1420),
                "flow_duration": (8.0, 45.0),
                "mean_iat": (0.01, 0.08),
            },
            "Chat": {
                "src_port": (49152, 65535),
                "dst_port": (443, 51820),
                "packet_count": (3, 20),
                "mean_pkt_size": (80, 320),
                "flow_duration": (0.2, 12.0),
                "mean_iat": (0.15, 2.50),
            },
            "VoIP": {
                "src_port": (49152, 65535),
                "dst_port": (500, 4500),
                "packet_count": (60, 260),
                "mean_pkt_size": (120, 360),
                "flow_duration": (5.0, 35.0),
                "mean_iat": (0.015, 0.05),
            },
            "File Transfer": {
                "src_port": (49152, 65535),
                "dst_port": (443, 1194),
                "packet_count": (120, 600),
                "mean_pkt_size": (1000, 1460),
                "flow_duration": (4.0, 30.0),
                "mean_iat": (0.005, 0.04),
            },
        }

        for category in TRAFFIC_CATEGORIES:
            p = profiles[category]
            for _ in range(samples_per_class):
                src_p = int(rng.integers(p["src_port"][0], p["src_port"][1] + 1))
                dst_p = int(rng.choice([p["dst_port"][0], p["dst_port"][1]]))
                pkt_cnt = int(rng.integers(p["packet_count"][0], p["packet_count"][1] + 1))
                mean_sz = float(rng.uniform(p["mean_pkt_size"][0], p["mean_pkt_size"][1]))
                std_sz = float(max(5.0, mean_sz * rng.uniform(0.05, 0.30)))
                total_bytes = int(pkt_cnt * mean_sz)
                duration = float(max(0.01, rng.uniform(p["flow_duration"][0], p["flow_duration"][1])))
                mean_iat = float(max(0.001, rng.uniform(p["mean_iat"][0], p["mean_iat"][1])))
                std_iat = float(max(0.0005, mean_iat * rng.uniform(0.1, 0.5)))
                pps = float(pkt_cnt / duration)
                bps = float(total_bytes / duration)

                rows.append(
                    {
                        "src_port": src_p,
                        "dst_port": dst_p,
                        "packet_count": pkt_cnt,
                        "total_bytes": total_bytes,
                        "mean_packet_size": round(mean_sz, 2),
                        "std_packet_size": round(std_sz, 2),
                        "flow_duration": round(duration, 4),
                        "mean_iat": round(mean_iat, 4),
                        "std_iat": round(std_iat, 4),
                        "packets_per_sec": round(pps, 2),
                        "bytes_per_sec": round(bps, 2),
                        "category": category,
                    }
                )

        anomaly_count = max(25, samples_per_class // 4)
        for idx in range(anomaly_count):
            base_cat = TRAFFIC_CATEGORIES[idx % len(TRAFFIC_CATEGORIES)]
            pkt_cnt = int(rng.integers(300, 1200))
            mean_sz = float(rng.choice([48.0, 64.0, 1480.0]))
            total_bytes = int(pkt_cnt * mean_sz)
            duration = float(rng.uniform(0.02, 0.35))
            mean_iat = float(rng.uniform(0.0001, 0.002))
            rows.append(
                {
                    "src_port": int(rng.integers(1024, 65535)),
                    "dst_port": int(rng.choice([22, 80, 443, 1194, 8080])),
                    "packet_count": pkt_cnt,
                    "total_bytes": total_bytes,
                    "mean_packet_size": round(mean_sz, 2),
                    "std_packet_size": round(mean_sz * 0.4, 2),
                    "flow_duration": round(duration, 4),
                    "mean_iat": round(mean_iat, 4),
                    "std_iat": round(mean_iat * 0.6, 4),
                    "packets_per_sec": round(pkt_cnt / duration, 2),
                    "bytes_per_sec": round(total_bytes / duration, 2),
                    "category": base_cat,
                }
            )

        df = pd.DataFrame(rows).sample(frac=1.0, random_state=self.random_state).reset_index(drop=True)
        dataset_path = PROCESSED_DATA_DIR / "training_flows.csv"
        df.to_csv(dataset_path, index=False)
        return df

    def _evaluate_pipeline(
        self,
        pipe: Pipeline,
        X_train: pd.DataFrame,
        y_train: np.ndarray,
        X_test: pd.DataFrame,
        y_test: np.ndarray,
        labels: list,
    ) -> Dict[str, Any]:
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=self.random_state)
        cv_scores = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1_weighted", n_jobs=-1)

        pipe.fit(X_train, y_train)
        y_pred = pipe.predict(X_test)
        y_prob = pipe.predict_proba(X_test)

        try:
            roc_auc = float(roc_auc_score(y_test, y_prob, multi_class="ovr", average="weighted"))
        except Exception:
            roc_auc = 0.0

        return {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision_weighted": round(
                float(precision_score(y_test, y_pred, average="weighted", zero_division=0)), 4
            ),
            "recall_weighted": round(
                float(recall_score(y_test, y_pred, average="weighted", zero_division=0)), 4
            ),
            "f1_weighted": round(
                float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4
            ),
            "roc_auc_ovr": round(roc_auc, 4),
            "cv_5fold_f1_mean": round(float(np.mean(cv_scores)), 4),
            "confusion_matrix": confusion_matrix(y_test, y_pred, labels=labels).tolist(),
        }

    def train_all(self, df: pd.DataFrame | None = None) -> Dict[str, Any]:
        """Random Forest, XGBoost, Soft-Voting Ensemble மற்றும் Isolation Forest மாதிரிகளைப் பயிற்றுவிக்கிறது."""
        if df is None:
            df = self.generate_training_dataset()

        X = df[self.feature_cols].fillna(0.0)
        y_text = df["category"].astype(str)

        encoder = LabelEncoder()
        y_encoded = encoder.fit_transform(y_text)
        classes_list = list(encoder.classes_)
        labels_idx = list(range(len(classes_list)))

        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y_encoded,
            test_size=0.2,
            random_state=self.random_state,
            stratify=y_encoded,
        )

        rf_clf = RandomForestClassifier(
            n_estimators=150, max_depth=16, random_state=self.random_state, n_jobs=-1
        )
        xgb_clf = XGBClassifier(
            n_estimators=150,
            max_depth=6,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="mlogloss",
            random_state=self.random_state,
            n_jobs=-1,
        )
        et_clf = ExtraTreesClassifier(
            n_estimators=150, max_depth=18, random_state=self.random_state, n_jobs=-1
        )

        rf_pipe = Pipeline([("scaler", RobustScaler()), ("clf", rf_clf)])
        xgb_pipe = Pipeline([("scaler", RobustScaler()), ("clf", xgb_clf)])

        ensemble_clf = VotingClassifier(
            estimators=[("rf", rf_clf), ("xgb", xgb_clf), ("et", et_clf)],
            voting="soft",
            weights=[1, 2, 1],
            n_jobs=-1,
        )
        ensemble_pipe = Pipeline([("scaler", RobustScaler()), ("clf", ensemble_clf)])

        rf_metrics = self._evaluate_pipeline(rf_pipe, X_train, y_train, X_test, y_test, labels_idx)
        xgb_metrics = self._evaluate_pipeline(xgb_pipe, X_train, y_train, X_test, y_test, labels_idx)
        ens_metrics = self._evaluate_pipeline(ensemble_pipe, X_train, y_train, X_test, y_test, labels_idx)

        # Feature Importance (XGBoost-இலிருந்து பிரித்தெடுத்தல்)
        fitted_xgb = xgb_pipe.named_steps["clf"]
        importances = fitted_xgb.feature_importances_
        feature_importance_dict = {
            feat: round(float(imp), 4)
            for feat, imp in sorted(zip(self.feature_cols, importances), key=lambda x: x[1], reverse=True)
        }

        candidates = {
            "Random Forest": (rf_metrics["f1_weighted"], rf_pipe),
            "XGBoost": (xgb_metrics["f1_weighted"], xgb_pipe),
            "Hybrid Ensemble (RF+XGB+ET)": (ens_metrics["f1_weighted"], ensemble_pipe),
        }
        best_name = max(candidates.keys(), key=lambda k: candidates[k][0])
        best_estimator = candidates[best_name][1]

        classifier_bundle = {
            "model_name": best_name,
            "model": best_estimator,
            "label_encoder": encoder,
            "classes": classes_list,
            "feature_columns": self.feature_cols,
            "feature_importance": feature_importance_dict,
        }
        joblib.dump(classifier_bundle, CLASSIFIER_MODEL_PATH)

        # Scaled Isolation Forest (Unsupervised Anomaly Detection)
        iso_pipe = Pipeline(
            [
                ("scaler", RobustScaler()),
                (
                    "iso",
                    IsolationForest(
                        n_estimators=150,
                        contamination=ANOMALY_CONTAMINATION,
                        random_state=self.random_state,
                        n_jobs=-1,
                    ),
                ),
            ]
        )
        iso_pipe.fit(X_train)
        joblib.dump(
            {"model": iso_pipe, "feature_columns": self.feature_cols},
            ANOMALY_MODEL_PATH,
        )

        metrics_payload: Dict[str, Any] = {
            "dataset_type": "Prototype Synthetic Flow Dataset (Lab Simulation)",
            "dataset_note": "Supports external labelled flow CSVs and raw PCAP ingestion using the same 11-feature schema.",
            "total_samples": int(len(df)),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "classes": classes_list,
            "selected_classifier": best_name,
            "feature_importance": feature_importance_dict,
            "models": {
                "Random Forest": rf_metrics,
                "XGBoost": xgb_metrics,
                "Hybrid Ensemble (RF+XGB+ET)": ens_metrics,
            },
            "anomaly_detector": {
                "algorithm": "Scaled Isolation Forest",
                "contamination": ANOMALY_CONTAMINATION,
            },
        }

        with open(METRICS_JSON_PATH, "w", encoding="utf-8") as f:
            json.dump(metrics_payload, f, indent=2)

        return metrics_payload