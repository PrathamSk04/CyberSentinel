import json
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.detection.risk_contract import EvidenceItem

logger = logging.getLogger("cybersentinel.ml")

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent / "ml_models"
MODEL_FILENAME = "message_classifier.joblib"
METADATA_FILENAME = "model_metadata.json"


class MessageMLClassifier:
    """Loads a pre-trained Scikit-learn Joblib pipeline once at startup.

    Honest behavior: if no trained model artifact exists on disk, `is_loaded` is False
    and predictions report `not_trained` rather than fabricating fake scores.
    """

    def __init__(self, model_dir: Path = DEFAULT_MODEL_DIR) -> None:
        self.model_dir = model_dir
        self.pipeline: Any | None = None
        self.metadata: dict[str, Any] = {}
        self.is_loaded: bool = False

    def load(self) -> bool:
        model_path = self.model_dir / MODEL_FILENAME
        meta_path = self.model_dir / METADATA_FILENAME
        if not model_path.exists():
            logger.info(
                "No trained ML model found at '%s'. Running in rule-based mode until a dataset is trained.",
                model_path,
            )
            self.pipeline = None
            self.metadata = {}
            self.is_loaded = False
            return False

        try:
            self.pipeline = joblib.load(model_path)
            if meta_path.exists():
                with meta_path.open("r", encoding="utf-8") as fh:
                    self.metadata = json.load(fh)
            self.is_loaded = True
            logger.info(
                "Loaded ML message classifier version='%s' classes=%s",
                self.model_version,
                self.metadata.get("classes", []),
            )
            return True
        except Exception as exc:
            logger.error("Failed to load ML model artifact: %s", type(exc).__name__)
            self.pipeline = None
            self.metadata = {}
            self.is_loaded = False
            return False

    @property
    def model_version(self) -> str:
        return str(self.metadata.get("model_version", "unknown-ml")) if self.is_loaded else "rules-only-v1"

    @property
    def status(self) -> str:
        return "loaded" if self.is_loaded else "not_trained"

    def predict(self, text: str) -> tuple[dict[str, Any] | None, list[EvidenceItem]]:
        """Return (prediction_dict, ml_evidence_items) or (None, []) when not trained."""
        if not self.is_loaded or self.pipeline is None:
            return None, []

        proba = self.pipeline.predict_proba([text])[0]
        classes = [str(c) for c in self.pipeline.classes_]
        scores = {cls: round(float(p), 4) for cls, p in zip(classes, proba)}
        top_idx = int(np.argmax(proba))
        top_label = classes[top_idx]
        top_score = float(proba[top_idx])

        # Risk-bearing classes (distinct labels preserved!)
        phishing_prob = scores.get("phishing", 0.0)
        spam_prob = scores.get("spam", 0.0)
        risk_signal = min(1.0, phishing_prob + 0.65 * spam_prob)

        prediction = {
            "predicted_label": top_label,
            "class_scores": scores,
            "validated_languages": self.metadata.get("validated_languages", ["en"]),
            "heuristic_ml_signal": round(risk_signal * 100, 1),
        }

        evidence: list[EvidenceItem] = []
        if top_label in ("phishing", "spam") and top_score >= 0.45:
            severity = "high" if top_label == "phishing" and top_score >= 0.7 else "medium"
            weight = int(round(risk_signal * 40))
            evidence.append(
                EvidenceItem(
                    id=f"ml-{top_label}",
                    category=f"ml_{top_label}_signal",
                    title=(
                        "ML model assessment: phishing-like text"
                        if top_label == "phishing"
                        else "ML model assessment: spam-like text"
                    ),
                    method="ml_based",
                    severity=severity,
                    weight=weight,
                    explanation=(
                        f"Our TF-IDF + Logistic Regression model ({self.model_version}) assigned its "
                        f"highest relative score ({top_score:.0%}) to the '{top_label}' class. "
                        "This is a statistical text pattern signal, not proof of fraud."
                    ),
                    recommendation="Compare this assessment against the concrete rule indicators and verify the sender independently.",
                    matched_text=None,
                    field="message",
                    is_model_assessment=True,
                )
            )
        return prediction, evidence


ml_classifier = MessageMLClassifier()
