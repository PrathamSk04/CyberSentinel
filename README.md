CyberSentinel
AI-Powered Cybersecurity Threat Detection and Intelligence Platform

CyberSentinel is an AI-powered cybersecurity platform that helps users detect suspicious messages, emails, malicious links, QR codes, and unusual digital activities. It combines explainable detection indicators, local static URL and QR analysis, MongoDB persistence, secure Gmail and Google Sign-In authentication, multilingual support, and ThreatPulse security advisories to assess risks and help identify emerging phishing campaigns.
Core Capabilities
1. Authentication & Security
- Gmail-based registration with a strong password policy and Argon2id password hashing.
- Five-minute, single-use OTP verification through Gmail SMTP STARTTLS.
- Google Sign-In with ID token verification and separate CyberSentinel OTP verification.
- Unique username collection for first-time Google users.
- Forgot/reset password flow with session revocation after password changes.
- HttpOnly and SameSite=Lax session cookies.
- Double-submit CSRF protection using X-CSRF-Token.
2. Message & Email Scanner
- 14 curated detection rules covering OTP/PIN/KYC requests, urgency, account suspension, lottery/payment scams, bank/government impersonation, and Hindi/Hinglish cues.
- Exact substring offsets for interactive suspicious-text highlighting.
- Sender-domain and brand impersonation checks.
- Static analysis of embedded URLs.
- Optional TF-IDF and Logistic Regression baseline ML model (ml_training/).
- Rules-only fallback when no trained ML artifact is available, with an honest not_trained status.
3. Static URL Threat Detector
- Local static URL parsing without visiting websites, resolving domains, or following redirects.
- Detection of:
  - Brand impersonation in subdomains.
  - Typosquatting and homoglyphs.
  - IP-based hosts.
  - @ user-info obfuscation.
  - URL shorteners.
  - Punycode and internationalized domains.
  - Risky file extensions such as .apk and .exe.
  - Double extensions.
  - Suspicious top-level domains.
4. QR Code Security Scanner
- Local in-memory QR decoding using zxing-cpp, with OpenCV fallback.
- Uploaded QR images are not stored on disk.
- Decoded URLs are passed directly to the static URL threat detector.
- Displays decoded content and associated risk assessment.
5. Dashboard & Scan History
- MongoDB-backed analytics:
  - Total Scans.
  - Likely Scams.
  - Suspicious.
  - No Strong Warnings.
- Empty states for new users.
- Paginated scan history.
- Search and filtering by risk level and scan type.
- User-owned scan deletion.
6. Multilingual Support
- English (en).
- Hindi (hi).
- Marathi (mr).
- Localized UI labels, explanation panels, and OTP emails.
- Transparency note explaining that the optional ML model is validated only on English datasets.
7. ThreatPulse
- Official security advisories from:
  - CISA KEV.
  - NCSC UK.
  - ACSC Australia.
  - CERT-EU.
- RSS-based threat intelligence.
- SHA-256-based deduplication.
- MongoDB caching.
- Feed freshness and stale-status indicators.
8. Digital Activity Anomaly Detection
- Detection of unusual digital activity patterns.
- Risk indicators and anomaly information surfaced through the platform's dashboard and security workflows.
Technology Stack
Component	Technologies
Frontend	React, TypeScript, Vite, Tailwind CSS
Routing	React Router
API communication	Axios
UI icons	Lucide Icons
Backend	Python, FastAPI
Validation	Pydantic v2
Database	MongoDB
Database driver	PyMongo
QR processing	zxing-cpp, OpenCV
Threat intelligence	feedparser
Machine Learning	Scikit-learn, TF-IDF, Logistic Regression
Database policy: MongoDB is the supported database. There is no SQLite or PostgreSQL fallback.
Project Structure
CyberSentinel/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── detection/
│   │   ├── schemas/
│   │   └── services/
│   ├── tests/
│   ├── .env.example
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   └── ...
│   ├── .env.example
│   └── package.json
│
├── ml_training/
│   ├── datasets/
│   └── scripts/
│
├── .gitignore
└── README.md
Local Setup — Windows PowerShell
Prerequisites
- Python version compatible with the project's backend dependencies.
- Node.js and npm.
- MongoDB local installation or MongoDB Atlas account.
- Git.
1. Clone the Repository
git clone https://github.com/PrathamSk04/CyberSentinel.git
cd CyberSentinel
2. Backend Setup
cd backend

python -m venv .venv

.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt

Copy-Item .env.example .env
Configure backend/.env with your own credentials:
APP_ENV=development
APP_NAME=CyberSentinel
FRONTEND_URL=http://localhost:5173

SESSION_SECRET=your_new_random_secret

MONGODB_URI=your_mongodb_connection_string
MONGODB_DB_NAME=cybersentinel

GOOGLE_CLIENT_ID=your_google_client_id

SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your_email@gmail.com
SMTP_PASSWORD=your_gmail_app_password

SCAN_RETENTION_DAYS=90
MAX_QR_UPLOAD_MB=5
THREATPULSE_REFRESH_HOURS=6
Start the backend:
python -m uvicorn app.main:app --reload
Backend URL:

http://127.0.0.1:8000

Health check:

http://127.0.0.1:8000/api/health
3. Frontend Setup
Open a second PowerShell terminal:
cd frontend

npm install

Copy-Item .env.example .env
Configure frontend/.env:
VITE_API_BASE_URL=/api
VITE_GOOGLE_CLIENT_ID=your_google_client_id
Ensure the Google Client ID matches the backend configuration.

Start the frontend:
npm run dev
Frontend URL:

http://localhost:5173

The frontend uses the Vite proxy to communicate with the backend through /api.
Running Tests & Production Build
Backend Tests
cd backend

.\.venv\Scripts\python.exe -m pytest -v
MongoDB integration tests automatically skip when local MongoDB is unreachable.
Frontend TypeScript Check
cd frontend

npx tsc -b
Frontend Production Build
npm run build
Optional — Training the Baseline ML Model
The optional message-classification model uses TF-IDF and Logistic Regression.

Refer to:

ml_training/datasets/SOURCES.md

for dataset sources and licensing information.

After placing the datasets in the appropriate directory:
cd ml_training/scripts

python prepare_data.py

python train_baseline.py

python evaluate_model.py
The platform continues to support rules-based detection when a trained ML model is unavailable.
Hackathon Demo Flow
1. Authentication: Register or sign in using Gmail OTP or Google Sign-In followed by CyberSentinel OTP verification.
2. Threat Scanner (/scanner):
   - Message / Email: Try an example, check the message, and inspect highlighted suspicious phrases in the explanation panel.
   - Link: Analyse a URL and inspect its URL Anatomy Breakdown.
   - QR Code: Upload a QR image, decode it, and inspect the associated risk score.
3. Dashboard (/): View scan analytics and risk distribution.
4. Scan History (/history): Search, filter, and manage previous scans.
5. ThreatPulse (/threatpulse): Explore official security advisories and feed freshness indicators.
6. Profile (/profile): Switch between English, Hindi, and Marathi.
Security & Privacy Notes
- Never commit .env files, passwords, API secrets, or database credentials.
- Configure your own MongoDB, Google OAuth, and Gmail SMTP credentials.
- Static URL analysis does not guarantee that a website is safe.
- Risk scores are heuristic indicators, not guaranteed probabilities of fraud.
- Optional ML detection must not be presented as trained unless a valid trained model is available.
- QR image handling is designed for local in-memory decoding; do not assume any additional privacy guarantees beyond the implemented application behavior.
CyberSentinel — Detect threats. Understand risks. Stay protected.