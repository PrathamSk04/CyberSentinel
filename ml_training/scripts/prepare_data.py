"""Prepare and deduplicate real, labeled datasets for CyberSentinel ML training.

Prevents data leakage by removing exact & normalized duplicates BEFORE stratified splitting,
and preserves `source_dataset` so evaluation can report independent per-dataset metrics.

Never fabricates synthetic rows or conflates `spam` with `phishing`.
"""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

ALLOWED_LABELS = {"benign", "spam", "phishing"}
WHITESPACE_RE = re.compile(r"\s+")
URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)


def normalize_text(text: str) -> str:
    """Light normalization preserving signal while unifying whitespace & URLs for dedup."""
    cleaned = str(text or "").strip().lower()
    cleaned = URL_RE.sub(" [URL] ", cleaned)
    cleaned = WHITESPACE_RE.sub(" ", cleaned)
    return cleaned.strip()


def load_uci_sms(path: Path) -> pd.DataFrame:
    """Load UCI SMS Spam Collection (tab-separated: ham/spam -> benign/spam)."""
    rows = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "\t" not in line:
                continue
            raw_label, text = line.split("\t", 1)
            raw_label = raw_label.strip().lower()
            if raw_label == "ham":
                label = "benign"
            elif raw_label == "spam":
                label = "spam"
            else:
                continue
            rows.append(
                {
                    "text": text.strip(),
                    "label": label,
                    "source_dataset": "uci_sms_spam",
                    "language": "en",
                }
            )
    return pd.DataFrame(rows)


def load_labeled_email_csv(path: Path) -> pd.DataFrame:
    """Load a preprocessed email CSV with canonical labels (benign | spam | phishing).

    Accepts either a `text` column or (`subject` + `body`).
    Requires explicit `label` values already mapped truthfully (no auto-conflating spam & phishing).
    """
    df = pd.read_csv(path)
    cols = {c.lower(): c for c in df.columns}

    if "label" not in cols:
        raise ValueError(f"{path} must contain a 'label' column with values in {sorted(ALLOWED_LABELS)}.")

    if "text" in cols:
        text_series = df[cols["text"]].fillna("").astype(str)
    elif "body" in cols:
        subj = df[cols["subject"]].fillna("").astype(str) if "subject" in cols else ""
        text_series = (subj + " " + df[cols["body"]].fillna("").astype(str)).str.strip()
    else:
        raise ValueError(f"{path} must contain either a 'text' column or a 'body' column.")

    out = pd.DataFrame(
        {
            "text": text_series,
            "label": df[cols["label"]].astype(str).str.strip().str.lower(),
            "source_dataset": (
                df[cols["source_dataset"]].astype(str)
                if "source_dataset" in cols
                else path.stem
            ),
            "language": df[cols["language"]].astype(str) if "language" in cols else "en",
        }
    )

    invalid = set(out["label"].unique()) - ALLOWED_LABELS
    if invalid:
        raise ValueError(
            f"Found unmapped labels {sorted(invalid)} in {path}. "
            f"Map explicitly to {sorted(ALLOWED_LABELS)} before training — never conflate spam and phishing."
        )
    return out


def prepare_splits(
    frames: list[pd.DataFrame],
    output_dir: Path,
    seed: int = 42,
) -> None:
    if not frames:
        raise RuntimeError("No input datasets were provided. See ml_training/datasets/SOURCES.md.")

    combined = pd.concat(frames, ignore_index=True)
    raw_count = len(combined)

    combined["text"] = combined["text"].fillna("").astype(str).str.strip()
    combined = combined[combined["text"].str.len() >= 3].copy()
    combined["norm_hash"] = combined["text"].apply(
        lambda t: hashlib.sha256(normalize_text(t).encode("utf-8")).hexdigest()
    )

    # Deduplicate BEFORE splitting to guarantee zero train/test leakage
    combined = combined.drop_duplicates(subset=["norm_hash"]).reset_index(drop=True)
    dedup_count = len(combined)

    # Stratify jointly on (source_dataset, label) when every stratum has >= 3 rows
    strata = combined["source_dataset"].astype(str) + "::" + combined["label"].astype(str)
    if strata.value_counts().min() < 3:
        strata = combined["label"]

    train_df, temp_df = train_test_split(
        combined,
        test_size=0.30,
        random_state=seed,
        stratify=strata,
    )
    temp_strata = temp_df["source_dataset"].astype(str) + "::" + temp_df["label"].astype(str)
    if temp_strata.value_counts().min() < 2:
        temp_strata = temp_df["label"]

    val_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        random_state=seed,
        stratify=temp_strata,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    cols = ["text", "label", "source_dataset", "language"]
    train_df[cols].to_csv(output_dir / "train.csv", index=False)
    val_df[cols].to_csv(output_dir / "val.csv", index=False)
    test_df[cols].to_csv(output_dir / "test.csv", index=False)

    print(f"Raw rows: {raw_count} | After dedup: {dedup_count} (removed {raw_count - dedup_count})")
    print(f"Split sizes -> train: {len(train_df)}, val: {len(val_df)}, test: {len(test_df)}")
    print("Label distribution (train):")
    print(train_df.groupby(["source_dataset", "label"]).size().to_string())


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare leak-free splits for CyberSentinel ML.")
    parser.add_argument("--uci-sms", type=Path, help="Path to UCI SMSSpamCollection TSV file")
    parser.add_argument("--email-csv", type=Path, help="Path to labeled email CSV (benign/spam/phishing)")
    parser.add_argument("--out", type=Path, default=Path("ml_training/artifacts/splits"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    frames: list[pd.DataFrame] = []
    if args.uci_sms:
        frames.append(load_uci_sms(args.uci_sms))
    if args.email_csv:
        frames.append(load_labeled_email_csv(args.email_csv))

    prepare_splits(frames, args.out, seed=args.seed)


if __name__ == "__main__":
    main()
