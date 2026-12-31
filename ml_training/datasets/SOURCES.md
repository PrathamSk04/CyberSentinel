# CyberSentinel ML Dataset Sources, Licenses & Label Policy

> **No datasets or trained model metrics are fabricated.** Place verified dataset files in this
> directory (`ml_training/datasets/`, gitignored) before running the training scripts.

## Label Separation Policy

**Spam and phishing are NOT interchangeable labels.**

CyberSentinel uses explicit 3-class labels so models and evaluations remain honest:

| Canonical Label | Meaning | Example |
| --- | --- | --- |
| `benign` | Legitimate, ordinary communication | Normal personal message, work email, real receipt |
| `spam` | Unsolicited commercial/bulk promotion (not necessarily credential theft) | Promotional blasts, unwanted ads |
| `phishing` | Deceptive impersonation, credential/OTP theft, or urgent financial fraud | Fake bank KYC suspension, OTP scam, fake prize claim with malicious link |

Evaluation reports **per-class and per-dataset** metrics independently.

## Recommended Public Datasets

### 1. UCI SMS Spam Collection (SMS: `benign` vs `spam`)
- **Source:** UCI Machine Learning Repository — https://archive.ics.uci.edu/dataset/228/sms+spam+collection
- **Size:** 5,574 English SMS messages (`ham`, `spam`).
- **License / Terms:** Free for academic/research use; cite the authors below.
- **Citation:** Almeida, T.A., Gómez Hidalgo, J.M., Silva, T.P. *Towards SMS Spam Filtering: Results Under a New Corpus*, IJISS, 2011.
- **Label mapping:** `ham` → `benign`, `spam` → `spam`.
- **Expected local file:** `ml_training/datasets/SMSSpamCollection` (tab-separated, no header).
- **Important limitation:** English SMS only, mostly UK/Singapore English (2011 era). Does **not** represent Indian UPI/bank phishing or Hindi/Marathi/Hinglish.

### 2. Phishing Email Dataset (Email: `benign` vs `phishing` / `spam`)
- **Source:** Al-Subaiey et al., Kaggle — *"Phishing Email Dataset"* (aggregating Enron, Ling, CEAS, Nazario, SpamAssassin).
- **License:** **CC BY-SA 4.0** (attribution required; share-alike for derivatives).
- **Label mapping:** Inspect the exact CSV columns/sub-source before mapping:
  - Keep `legitimate` / `ham` → `benign`.
  - Map Nazario/confirmed phishing corpora → `phishing`.
  - Do **not** blindly rename bulk `spam` rows to `phishing` unless the source dataset genuinely labels phishing.
- **Expected local file:** `ml_training/datasets/phishing_emails.csv` with columns `text` (or `subject`+`body`), `label` (`benign` | `spam` | `phishing`), and optional `source_dataset`.

## Multilingual Limitation Disclosure

Validated, appropriately licensed **Hindi, Marathi, and Hinglish** phishing/scam datasets are currently scarce. Do **not** assume machine-translating English datasets yields validated multilingual detection. Until verified native-language corpora are added and independently evaluated, CyberSentinel's ML classifier is labeled **English-only** and non-English detection relies transparently on curated rule patterns.
