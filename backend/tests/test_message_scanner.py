import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.config import Settings
from app.core.database import Collections
from app.core.indexes import ensure_indexes
from app.core.rate_limit import rate_limiter
from app.core.security import hash_password, utcnow
from app.detection.message_scanner import scan_message
from app.detection.ml_classifier import MessageMLClassifier
from app.main import create_app

TEST_DB_NAME = "cybersentinel_test_scanner"


def test_benign_message_has_no_strong_warning_signs():
    res = scan_message(
        message="Hi team, sharing the meeting notes from today's project standup at 11 AM.",
        subject="Meeting notes",
        sender="colleague@company.example",
    )
    assert res.risk_level == "no_strong_warning_signs"
    assert res.risk_score < 30
    assert res.ml_status == "not_trained"
    assert res.ml_prediction is None
    assert "NOT proven safe" in res.disclaimer


def test_single_bank_mention_alone_stays_green():
    res = scan_message(
        message="I transferred rent using HDFC mobile app this morning.",
        sender="friend@gmail.com",
    )
    assert res.risk_level == "no_strong_warning_signs"
    assert res.risk_score < 30


def test_phishing_message_scores_high_with_exact_evidence_spans():
    msg = (
        "Final warning: Your SBI account will be suspended within 30 minutes because KYC is expired. "
        "Click here to update your PAN card and share your OTP immediately: "
        "http://sbi-kyc-fake.invalid/login"
    )
    subject = "URGENT: Account suspension"
    sender = "SBI Support <sbi.alerts.verify@gmail.com>"

    res = scan_message(message=msg, subject=subject, sender=sender)
    assert res.risk_level == "likely_scam"
    assert res.risk_score >= 65
    assert "http://sbi-kyc-fake.invalid/login" in res.extracted_urls

    # Every text span must match the exact substring of the submitted input
    for item in res.evidence:
        if item.field == "message" and item.start is not None and item.end is not None:
            assert msg[item.start : item.end].strip() == item.matched_text
        if item.field == "subject" and item.start is not None and item.end is not None:
            assert subject[item.start : item.end].strip() == item.matched_text


def test_lottery_prize_scam_detected():
    res = scan_message(
        message=(
            "Congratulations! You have won ₹25,00,000 in our lucky draw. "
            "Pay a processing fee of ₹1500 via UPI today only to claim your prize."
        )
    )
    assert res.risk_level in ("suspicious", "likely_scam")
    assert res.risk_score >= 48
    cats = {e.category for e in res.evidence}
    assert "lottery_prize" in cats
    assert "payment_demand" in cats


def test_hindi_and_hinglish_otp_cues_detected():
    hindi = scan_message(
        message="चेतावनी: तुरंत अपना ओटीपी शेयर करें वरना आपका खाता बंद हो जाएगा।"
    )
    assert hindi.risk_score >= 65
    assert hindi.risk_level == "likely_scam"

    hinglish = scan_message(
        message="Urgent! Apna OTP turant bhej do warna SIM block ho jayega."
    )
    assert hinglish.risk_score >= 65


def test_missing_model_artifact_reports_not_trained(tmp_path):
    clf = MessageMLClassifier(model_dir=tmp_path)
    assert clf.load() is False
    assert clf.status == "not_trained"
    pred, evidence = clf.predict("Urgent verify your bank account")
    assert pred is None
    assert evidence == []


@pytest.fixture
def scanner_api_env(monkeypatch):
    test_settings = Settings(
        _env_file=None,
        app_env="test",
        session_secret="test-scanner-secret-key-minimum-32-characters",
        mongodb_uri="mongodb://localhost:27017",
        mongodb_db_name=TEST_DB_NAME,
    )
    client = MongoClient(
        test_settings.mongodb_uri, serverSelectionTimeoutMS=2500, tz_aware=True
    )
    try:
        client.admin.command("ping")
    except Exception:
        client.close()
        pytest.skip("Local MongoDB is not reachable from this environment.")

    db = client[TEST_DB_NAME]
    client.drop_database(TEST_DB_NAME)
    ensure_indexes(db)
    rate_limiter.clear()

    now = utcnow()
    db[Collections.USERS].insert_one(
        {
            "_id": "user-scan-1",
            "full_name": "Scanner User",
            "username": "scanner_user",
            "username_lower": "scanner_user",
            "email": "scanner@gmail.com",
            "google_sub": None,
            "password_hash": hash_password("StrongPassword!1"),
            "role": "user",
            "is_verified": True,
            "preferred_language": "en",
            "created_at": now,
            "updated_at": now,
        }
    )

    monkeypatch.setattr("app.core.security.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.core.config.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.services.auth_service.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.api.deps.get_db", lambda: db)
    monkeypatch.setattr("app.core.database.get_db", lambda: db)

    test_client = TestClient(create_app())
    try:
        yield test_client, db
    finally:
        test_client.close()
        client.drop_database(TEST_DB_NAME)
        client.close()
        rate_limiter.clear()


def test_scan_message_endpoint_auth_csrf_and_persistence(scanner_api_env):
    client, db = scanner_api_env

    # Unauthenticated request rejected & saves nothing
    unauth = client.post("/api/scan/message", json={"message": "Hello"})
    assert unauth.status_code == 401
    assert db[Collections.SCANS].count_documents({}) == 0

    # Sign in
    login = client.post(
        "/api/auth/login",
        json={"email": "scanner@gmail.com", "password": "StrongPassword!1"},
    )
    assert login.status_code == 200
    csrf = client.cookies.get("cs_csrf")

    # Missing CSRF rejected
    no_csrf = client.post("/api/scan/message", json={"message": "Hello"})
    assert no_csrf.status_code == 403
    assert db[Collections.SCANS].count_documents({}) == 0

    # Invalid blank message does NOT save a record
    invalid = client.post(
        "/api/scan/message",
        json={"message": "   "},
        headers={"X-CSRF-Token": csrf},
    )
    assert invalid.status_code == 422
    assert db[Collections.SCANS].count_documents({}) == 0

    # Successful scan saves exactly 1 record owned by the user
    ok = client.post(
        "/api/scan/message",
        json={
            "subject": "Urgent alert",
            "sender": "SBI Help <help@gmail.com>",
            "message": "Your account will be blocked immediately. Share OTP now.",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["risk_level"] == "likely_scam"
    assert body["ml_status"] == "not_trained"
    assert db[Collections.SCANS].count_documents({"user_id": "user-scan-1"}) == 1
    saved = db[Collections.SCANS].find_one({"_id": body["scan_id"]})
    assert saved is not None
    assert saved["scan_type"] == "message"
