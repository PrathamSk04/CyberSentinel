
import io
from datetime import datetime, timedelta, timezone

import pytest
import zxingcpp
from fastapi import HTTPException
from fastapi.testclient import TestClient
from PIL import Image
from pymongo import MongoClient

from app.core.config import Settings
from app.core.database import Collections
from app.core.indexes import ensure_indexes
from app.core.rate_limit import rate_limiter
from app.core.security import hash_password, utcnow
from app.detection.qr_scanner import scan_qr_code
from app.detection.threatpulse import (
    _cache,
    _content_hash,
    _parse_rss_feed,
    get_failure_status,
)
from app.main import create_app


TEST_DB_NAME = "cybersentinel_test_qr_dash"


def _make_qr_png_bytes(payload: str) -> bytes:
    bc = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    img = zxingcpp.write_barcode_to_image(bc, scale=6)
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="PNG")
    return buf.getvalue()


def test_qr_scanner_decodes_url_and_flags_phishing():
    png_bytes = _make_qr_png_bytes(
        "http://sbi.co.in.kyc-verify-account.xyz/login?otp=required"
    )
    result = scan_qr_code(png_bytes)

    assert result.scan_type == "qr"
    assert result.risk_level == "likely_scam"
    assert result.risk_score >= 65
    assert result.url_components is not None
    assert result.url_components["registrable_domain"] == "kyc-verify-account.xyz"


def test_qr_scanner_plain_text_and_invalid_image():
    png_bytes = _make_qr_png_bytes("Meeting room B2 at 3 PM")
    result = scan_qr_code(png_bytes)

    assert result.scan_type == "qr"
    assert result.risk_level == "no_strong_warning_signs"
    assert result.risk_score == 0

    with pytest.raises(HTTPException) as exc_info:
        scan_qr_code(b"not-a-valid-image")

    assert exc_info.value.status_code == 400


def test_threatpulse_dedup_and_failure_fallback(monkeypatch):
    h1 = _content_hash("Advisory A", "https://example.org/a", "2026-01-01")
    h2 = _content_hash("Advisory A", "https://example.org/a", "2026-01-01")
    h3 = _content_hash("Advisory B", "https://example.org/b", "2026-01-01")

    assert h1 == h2
    assert h1 != h3

    def _boom(_url: str):
        raise RuntimeError("Network unreachable")

    monkeypatch.setattr("app.detection.threatpulse.feedparser.parse", _boom)

    prev_count = _cache["failure_count"].get("cisa_kev", 0)

    entries = _parse_rss_feed(
        "cisa_kev",
        {
            "name": "CISA",
            "url": "https://example.invalid/feed.xml",
            "attributes": {
                "title": "title",
                "description": "description",
                "link": "link",
                "published": "published",
            },
        },
    )

    assert entries == []

    status_map = get_failure_status()
    assert status_map["cisa_kev"]["failure_count"] == prev_count + 1
    assert status_map["cisa_kev"]["success"] is False


@pytest.fixture
def qr_dash_env(monkeypatch):
    test_settings = Settings(
        _env_file=None,
        app_env="test",
        session_secret="test-qr-dash-secret-minimum-32-characters",
        mongodb_uri="mongodb://localhost:27017",
        mongodb_db_name=TEST_DB_NAME,
    )

    client = MongoClient(
        test_settings.mongodb_uri,
        serverSelectionTimeoutMS=2000,
        tz_aware=True,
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
            "_id": "user-qr-1",
            "full_name": "QR User",
            "username": "qr_user",
            "username_lower": "qr_user",
            "email": "qruser@gmail.com",
            "google_sub": None,
            "password_hash": hash_password("StrongPassword!1"),
            "role": "user",
            "is_verified": True,
            "preferred_language": "en",
            "created_at": now,
            "updated_at": now,
        }
    )

    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: test_settings,
    )
    monkeypatch.setattr(
        "app.core.config.get_settings",
        lambda: test_settings,
    )
    monkeypatch.setattr(
        "app.services.auth_service.get_settings",
        lambda: test_settings,
    )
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


def test_qr_and_dashboard_endpoints_with_mongodb(qr_dash_env):
    client, db = qr_dash_env

    assert client.get("/api/dashboard/summary").status_code == 401

    login = client.post(
        "/api/auth/login",
        json={
            "email": "qruser@gmail.com",
            "password": "StrongPassword!1",
        },
    )

    assert login.status_code == 200
    csrf = client.cookies.get("cs_csrf")

    # Initial dashboard summary is zeroed.
    summary0 = client.get("/api/dashboard/summary").json()
    assert summary0["total_checks"] == 0

    # Upload QR PNG.
    png_bytes = _make_qr_png_bytes(
        "http://sbi.co.in.kyc-verify-account.xyz/login"
    )

    qr_res = client.post(
        "/api/scan/qr",
        files={"file": ("test_qr.png", png_bytes, "image/png")},
        headers={"X-CSRF-Token": csrf},
    )

    assert qr_res.status_code == 200
    scan_id = qr_res.json()["scan_id"]
    assert qr_res.json()["scan_type"] == "qr"

    assert db[Collections.SCANS].count_documents(
        {"user_id": "user-qr-1"}
    ) == 1

    # Dashboard summary reflects real scan.
    summary1 = client.get("/api/dashboard/summary").json()

    assert summary1["total_checks"] == 1
    assert summary1["likely_scams"] == 1

    # History search and delete.
    hist = client.get(
        "/api/dashboard/recent-scans",
        params={"q": "kyc-verify"},
    ).json()

    assert hist["total"] == 1

    del_res = client.delete(
        f"/api/dashboard/scans/{scan_id}",
        headers={"X-CSRF-Token": csrf},
    )

    assert del_res.status_code == 200

    assert db[Collections.SCANS].count_documents(
        {"user_id": "user-qr-1"}
    ) == 0


# -------------------------------------------------------------------
# Behavioural anomaly endpoint tests
# -------------------------------------------------------------------


def _login_qr_test_user(client):
    response = client.post(
        "/api/auth/login",
        json={
            "email": "qruser@gmail.com",
            "password": "StrongPassword!1",
        },
    )

    assert response.status_code == 200


def test_anomaly_endpoint_requires_authentication(qr_dash_env):
    client, _ = qr_dash_env

    response = client.get("/api/anomaly/me")

    assert response.status_code == 401


def test_anomaly_endpoint_returns_insufficient_data(qr_dash_env):
    client, _ = qr_dash_env

    _login_qr_test_user(client)

    response = client.get("/api/anomaly/me")

    assert response.status_code == 200

    report = response.json()

    assert report["user_id"] == "user-qr-1"
    assert report["anomaly_level"] == "insufficient_data"
    assert report["anomaly_score"] is None
    assert report["baseline_eligible"] is False


def test_anomaly_endpoint_with_sufficient_history_and_user_isolation(
    qr_dash_env,
):
    client, db = qr_dash_env

    _login_qr_test_user(client)

    scans_collection = db[Collections.SCANS]

    # Use complete UTC calendar days.
    today = datetime.now(timezone.utc).replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )

    baseline_start = today - timedelta(days=21)
    evaluation_start = today - timedelta(days=7)

    own_scans = []

    # Baseline: 14 complete days, 2 scans per day = 28 scans.
    for day_offset in range(14):
        scan_day = baseline_start + timedelta(days=day_offset)

        for hour in (10, 11):
            own_scans.append(
                {
                    "user_id": "user-qr-1",
                    "created_at": scan_day.replace(hour=hour),
                    "risk_level": "safe",
                    "scan_type": "message",
                }
            )

    # Evaluation: 7 complete days, 1 suspicious scan per day.
    for day_offset in range(7):
        scan_day = evaluation_start + timedelta(days=day_offset)

        own_scans.append(
            {
                "user_id": "user-qr-1",
                "created_at": scan_day.replace(hour=12),
                "risk_level": "suspicious",
                "scan_type": "url",
            }
        )

    scans_collection.insert_many(own_scans)

    response = client.get("/api/anomaly/me")

    assert response.status_code == 200

    report = response.json()

    # DEBUG: Inspect the actual anomaly report.
    print("\n========== ANOMALY API RESPONSE ==========")
    print(report)
    print("==========================================\n")

    assert report["user_id"] == "user-qr-1"
    assert report["baseline_eligible"] is True
    assert report["anomaly_score"] is not None

    assert report["anomaly_level"] in {
        "normal",
        "moderate",
        "high",
    }

    assert isinstance(report["factors"], list)
    assert len(report["factors"]) > 0

    # Save the report before adding another user's records.
    original_score = report["anomaly_score"]
    original_factors = report["factors"]

    # Insert unrelated scans belonging to another user.
    other_user_scans = []

    for day_offset in range(21):
        scan_day = baseline_start + timedelta(days=day_offset)

        other_user_scans.append(
            {
                "user_id": "another-user",
                "created_at": scan_day.replace(hour=14),
                "risk_level": "likely_scam",
                "scan_type": "qr",
            }
        )

    scans_collection.insert_many(other_user_scans)

    isolated_response = client.get("/api/anomaly/me")

    assert isolated_response.status_code == 200

    isolated_report = isolated_response.json()

    # Other users' records must not change this user's report.
    assert isolated_report["user_id"] == "user-qr-1"
    assert isolated_report["anomaly_score"] == original_score
    assert isolated_report["factors"] == original_factors
