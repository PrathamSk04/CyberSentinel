import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.config import Settings
from app.core.database import Collections
from app.core.indexes import ensure_indexes
from app.core.rate_limit import rate_limiter
from app.core.security import hash_password, utcnow
from app.detection.url_detector import analyze_url, parse_url_components
from app.main import create_app

TEST_DB_NAME = "cybersentinel_test_url"


def test_url_parser_defanging_and_anatomy():
    comp = parse_url_components("hxxps://sbi.co.in.kyc-update.xyz/login?user=123")
    assert comp.scheme == "https"
    assert comp.host == "sbi.co.in.kyc-update.xyz"
    assert comp.registrable_domain == "kyc-update.xyz"
    assert comp.subdomain == "sbi.co.in"


def test_safe_official_url_stays_green():
    res, comp = analyze_url("https://www.rbi.org.in/scripts/BS_PressReleaseDisplay.aspx")
    assert res.risk_level == "no_strong_warning_signs"
    assert res.risk_score < 30
    assert comp.registrable_domain == "rbi.org.in"


def test_lookalike_brand_typosquatting_detected():
    res, comp = analyze_url("http://sbi.co.in.account-verify-login.xyz/secure")
    assert res.risk_level == "likely_scam"
    assert res.risk_score >= 65
    cats = {e.category for e in res.evidence}
    assert "brand_in_subdomain" in cats


def test_ip_host_and_userinfo_trick_detected():
    res, comp = analyze_url("https://trusted.bank.com@192.168.1.1/admin")
    # Combined userinfo @ trick + raw IP host yields strong suspicion (score 62–66, likely_scam threshold = 65).
    assert res.risk_level == "likely_scam"
    assert res.risk_score >= 65
    cats = {e.category for e in res.evidence}
    assert "userinfo_obfuscation" in cats
    assert "ip_host" in cats


def test_dangerous_executable_extension_detected():
    res, comp = analyze_url("https://example.com/downloads/kyc_update_form.apk")
    assert res.risk_level in ("suspicious", "likely_scam")
    cats = {e.category for e in res.evidence}
    assert "risky_file_extension" in cats


@pytest.fixture
def url_api_env(monkeypatch):
    test_settings = Settings(
        _env_file=None,
        app_env="test",
        session_secret="test-url-secret-key-minimum-32-characters",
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
            "_id": "user-url-1",
            "full_name": "URL User",
            "username": "url_user",
            "username_lower": "url_user",
            "email": "urluser@gmail.com",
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


def test_url_scan_endpoint_auth_csrf_and_persistence(url_api_env):
    client, db = url_api_env

    # Unauthenticated rejected
    assert client.post("/api/scan/url", json={"url": "https://example.com"}).status_code == 401

    # Login
    login = client.post(
        "/api/auth/login",
        json={"email": "urluser@gmail.com", "password": "StrongPassword!1"},
    )
    assert login.status_code == 200
    csrf = client.cookies.get("cs_csrf")

    # Invalid URL format (spaces) returns 422 and saves nothing
    bad = client.post(
        "/api/scan/url",
        json={"url": "https://example .com/bad"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 422
    assert db[Collections.SCANS].count_documents({}) == 0

    # Successful URL scan saves 1 record with url_components
    ok = client.post(
        "/api/scan/url",
        json={"url": "http://sbi.co.in.phishing-example.xyz/login"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["scan_type"] == "url"
    assert body["url_components"] is not None
    assert body["url_components"]["registrable_domain"] == "phishing-example.xyz"
    assert db[Collections.SCANS].count_documents({"user_id": "user-url-1"}) == 1
