# CyberSentinel

AI-Powered Cybersecurity Threat Detection and Intelligence Platform.

CyberSentinel helps users detect suspicious messages, emails, links, and QR codes with **explainable detection indicators**, **local static URL & QR analysis**, **real MongoDB persistence**, **secure Gmail + Google Sign-In authentication**, **English / Hindi / Marathi UI & OTP emails**, and **ThreatPulse official security advisories**.

---

## Core Capabilities

- **Authentication & Security (`Phase 3`)**
  - Gmail-only registration with strong password policy (Argon2id hashing) and 5-minute single-use OTP over Gmail SMTP STARTTLS
  - Google Sign-In (ID token verification) + separate CyberSentinel OTP + unique username collection for first-time Google users
  - Forgot/reset password flow with session revocation on password change
  - HttpOnly + SameSite=Lax session cookies and double-submit `X-CSRF-Token` protection
- **Message & Email Scanner (`Phase 4`)**
  - 14 curated rules (OTP/PIN/KYC requests, urgency, account suspension, lottery/payment scams, bank/government impersonation, Hindi/Hinglish cues) with exact substring offsets for interactive UI highlighting
  - Sender domain vs. brand impersonation checks + static analysis of embedded URLs
  - Optional TF-IDF + Logistic Regression baseline ML model (`ml_training/`); honestly reports `"not_trained"` and runs rules-only when no trained artifact is present
- **Static URL Threat Detector (`Phase 5`)**
  - 100% local static parsing (never visits, resolves, or follows redirects)
  - Detects brand-in-subdomain, typosquatting/homoglyphs, IP hosts, `@` userinfo obfuscation, URL shorteners, Punycode/IDN, risky file extensions (`.apk`, `.exe`, etc.), double extensions, and suspicious TLDs
- **QR Code Security Scanner (`Phase 6`)**
  - Local in-memory decoding via `zxing-cpp` with OpenCV fallback (uploaded images are never stored on disk)
  - Passes decoded URLs directly to the static URL detector
- **Dashboard & Scan History (`Phase 7`)**
  - Real MongoDB analytics (`Total Scans`, `Likely Scams`, `Suspicious`, `No Strong Warnings`) with empty states for new users
  - Paginated scan history with search, risk-level/type filters, and user-owned scan deletion
- **Multilingual Support (`Phase 8`)**
  - English (`en`), Hindi (`hi`), and Marathi (`mr`) UI labels, explanation panels, and OTP emails
  - Honest transparency note that the optional ML model is validated only on English datasets
- **ThreatPulse (`Phase 9`)**
  - Official RSS advisories from CISA KEV, NCSC UK, ACSC Australia, and CERT-EU with SHA-256 deduplication, MongoDB caching, and freshness/stale status indicators

---

## Tech Stack

- **Frontend:** React, TypeScript, Vite, Tailwind CSS, React Router, Axios, Lucide Icons
- **Backend:** Python (3.14+), FastAPI, Pydantic v2, PyMongo, OpenCV, `zxing-cpp`, `feedparser`, Scikit-learn
- **Database:** MongoDB only (no SQLite/PostgreSQL fallback)

---

## Local Setup (Windows PowerShell)

### 1. MongoDB
Start your local MongoDB service (or use MongoDB Atlas) and ensure it is reachable at `mongodb://localhost:27017`.

### 2. Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit backend/.env with your MONGODB_URI, SESSION_SECRET, GOOGLE_CLIENT_ID, SMTP_USERNAME, SMTP_PASSWORD (Gmail App Password)
python -m app.main
```
Wait for: `Uvicorn running on http://127.0.0.1:8000`  
Health check: `http://127.0.0.1:8000/api/health`

### 3. Frontend
Open a second PowerShell window:
```powershell
cd frontend
npm install
Copy-Item .env.example .env
# Ensure VITE_GOOGLE_CLIENT_ID matches GOOGLE_CLIENT_ID in backend/.env
npm run dev
```
Open: `http://localhost:5173` (Vite proxies `/api` to `http://127.0.0.1:8000`).

---

## Running Tests & Builds

### Backend Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
*(Note: MongoDB integration tests automatically skip if local MongoDB is unreachable.)*

### Frontend Typecheck & Production Build
```powershell
cd frontend
npx tsc -b
npm run build
```

---

## Optional: Training the Baseline ML Model

See `ml_training/datasets/SOURCES.md` for dataset sources and licensing. Once datasets are placed in `ml_training/datasets/`:
```powershell
cd ml_training/scripts
python prepare_data.py
python train_baseline.py
python evaluate_model.py
```

---

## Quick Hackathon Demo Flow

1. **Sign In / Register** at `/login` or `/register` (email + Gmail OTP, or Google Sign-In + OTP).
2. **Threat Scanner (`/scanner`)**:
   - **Message / Email**: Click *Try an example* → *Check Message* → inspect highlighted phrases in *"Why is this suspicious?"*.
   - **Link**: Switch to *Link* → *Try an example* → *Check Link* → inspect *URL Anatomy Breakdown*.
   - **QR Code**: Switch to *QR Code* → upload a QR image → *Scan QR Code* → view decoded URL + risk score.
3. **Dashboard (`/`) & Scan History (`/history`)**: View updated analytics counts, filter/search scans, or delete a scan.
4. **ThreatPulse (`/threatpulse`)**: View live official security advisories with source attribution and freshness badges.
5. **Multilingual (`/profile`)**: Switch between **English**, **Hindi (हिन्दी)**, and **Marathi (मराठी)** and observe the localized UI and explanation panels.
