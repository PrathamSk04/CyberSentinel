"""Train the baseline CyberSentinel TF-IDF + LogisticRegression classifier.

Saves:
  - message_classifier_<version>.joblib
  - model_metadata.json (version, classes, dataset sources, real validation/test metrics)

Note: Scores output by this model are heuristic indicators, not statistically calibrated
probabilities of real-world fraud.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline


def build_pipeline(seed: int = 42) -> Pipeline:
    """Word + character n-gram TF-IDF fed into balanced LogisticRegression."""
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    max_features=30000,
                    sublinear_tf=True,
                    lowercase=True,
                    min_df=2,
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=20000,
                    sublinear_tf=True,
                    lowercase=True,
                    min_df=3,
                ),
            ),
        ]
    )
    clf = LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=seed,
    )
    return Pipeline([("features", features), ("clf", clf)])


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, labels: list[str]) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    total = int(cm.sum())
    per_class = {}
    for idx, lbl in enumerate(labels):
        tp = int(cm[idx, idx])
        fp = int(cm[:, idx].sum() - tp)
        fn = int(cm[idx, :].sum() - tp)
        tn = int(total - tp - fp - fn)
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        per_class[lbl] = {
            "precision": round(float(precision_score(y_true == lbl, y_pred == lbl, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true == lbl, y_pred == lbl, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true == lbl, y_pred == lbl, zero_division=0)), 4),
            "fpr": round(fpr, 4),
            "fnr": round(fnr, 4),
            "support": int((y_true == lbl).sum()),
        }

    return {
        "sample_size": total,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "labels": labels,
        "confusion_matrix": cm.tolist(),
        "per_class": per_class,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberSentinel baseline message classifier.")
    parser.add_argument("--splits-dir", type=Path, default=Path("ml_training/artifacts/splits"))
    parser.add_argument("--out-dir", type=Path, default=Path("backend/app/ml_models"))
    parser.add_argument("--version", type=str, default="v1.0.0-baseline")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    train_df = pd.read_csv(args.splits_dir / "train.csv")
    val_df = pd.read_csv(args.splits_dir / "val.csv")
    test_df = pd.read_csv(args.splits_dir / "test.csv")

    labels = sorted(train_df["label"].unique().tolist())
    pipeline = build_pipeline(seed=args.seed)
    pipeline.fit(train_df["text"].astype(str), train_df["label"].astype(str))

    val_pred = pipeline.predict(val_df["text"].astype(str))
    test_pred = pipeline.predict(test_df["text"].astype(str))

    overall_test = compute_metrics(test_df["label"].to_numpy(), test_pred, labels)
    per_dataset = {}
    for ds_name, group in test_df.groupby("source_dataset"):
        g_idx = group.index.to_numpy()
        ds_labels = sorted(group["label"].unique().tolist())
        per_dataset[str(ds_name)] = compute_metrics(
            group["label"].to_numpy(),
            test_pred[g_idx],
            ds_labels,
        )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    model_filename = "message_classifier.joblib"
    joblib.dump(pipeline, args.out_dir / model_filename)

    metadata = {
        "model_version": args.version,
        "algorithm": "TfidfVectorizer(word+char_wb) + LogisticRegression(class_weight=balanced)",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "classes": labels,
        "validated_languages": sorted(train_df["language"].unique().tolist()),
        "datasets": sorted(train_df["source_dataset"].unique().tolist()),
        "train_sample_size": int(len(train_df)),
        "validation_metrics": compute_metrics(val_df["label"].to_numpy(), val_pred, labels),
        "test_metrics_overall": overall_test,
        "test_metrics_by_dataset": per_dataset,
        "note": (
            "Spam and phishing are kept as distinct labels where dataset annotations permit. "
            "Model outputs are heuristic risk signals, not statistically calibrated fraud probabilities."
        ),
    }

    with (args.out_dir / "model_metadata.json").open("w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    print(f"Saved model to {args.out_dir / model_filename}")
    print(f"Saved metadata to {args.out_dir / 'model_metadata.json'}")
    print("\nOverall test classification report:")
    print(classification_report(test_df["label"], test_pred, zero_division=0))


if __name__ == "__main__":
    main()
