"""Re-evaluate a saved CyberSentinel Joblib model on an independent held-out CSV."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate a trained CyberSentinel message model.")
    parser.add_argument("--model", type=Path, default=Path("backend/app/ml_models/message_classifier.joblib"))
    parser.add_argument("--test-csv", type=Path, required=True)
    args = parser.parse_args()

    pipeline = joblib.load(args.model)
    df = pd.read_csv(args.test_csv)
    y_true = df["label"].astype(str)
    y_pred = pipeline.predict(df["text"].astype(str))
    labels = sorted(set(y_true.unique()) | set(y_pred))

    print(f"Evaluated {len(df)} sample(s) from {args.test_csv}")
    print(classification_report(y_true, y_pred, labels=labels, zero_division=0))
    print("Confusion matrix (rows=true, cols=pred):", labels)
    print(json.dumps(confusion_matrix(y_true, y_pred, labels=labels).tolist()))


if __name__ == "__main__":
    main()
