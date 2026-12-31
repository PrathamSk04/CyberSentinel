from datetime import timedelta

import pytest
from fastapi import HTTPException, status
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.config import Settings
from app.core.database import Collections
from app.core.indexes import ensure_indexes
from app.core.rate_limit import rate_limiter
from app.core.security import utcnow
from app.main import create_app
from app.services.email_service import render_otp_email
from app.services.google_auth_service import VerifiedGoogleIdentity

TEST_DB_NAME = "cybersentinel_test_auth"


@pytest.fixture
def auth_env(monkeypatch):
    """Isolated MongoDB test database + mocked SMTP and Google token verification."""
    test_settings = Settings(
        _env_file=None,
        app_env="test",
        session_secret="test-only-signing-secret-minimum-32-chars-ok",
        mongodb_uri="mongodb://localhost:27017",
        mongodb_db_name=TEST_DB_NAME,
        google_client_id="test-client-id.apps.googleusercontent.com",
        smtp_username="sender@gmail.com",
        smtp_password="fake-app-password",
    )

    client = MongoClient(
        test_settings.mongodb_uri,
        serverSelectionTimeoutMS=2500,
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

    sent_emails: list[dict[str, str]] = []

    def fake_send_otp(to_email: str, otp: str, purpose: str, language: str = "en") -> None:
        sent_emails.append(
            {"to": to_email, "otp": otp, "purpose": purpose, "language": language}
        )

    monkeypatch.setattr("app.core.security.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.core.config.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.services.auth_service.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.services.auth_service.send_otp_email", fake_send_otp)
    monkeypatch.setattr("app.api.deps.get_db", lambda: db)
    monkeypatch.setattr("app.core.database.get_db", lambda: db)

    app = create_app()
    test_client = TestClient(app)

    try:
        yield test_client, db, sent_emails, monkeypatch
    finally:
        test_client.close()
        client.drop_database(TEST_DB_NAME)
        client.close()
        rate_limiter.clear()


def _csrf_headers(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("cs_csrf", "")
    return {"X-CSRF-Token": token} if token else {}


def _register_and_verify(client: TestClient, sent_emails: list, email="alice@gmail.com", username="alice_sec"):
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Test",
            "username": username,
            "email": email,
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
            "preferred_language": "en",
        },
    )
    assert res.status_code == 200, res.text
    otp = sent_emails[-1]["otp"]
    v = client.post("/api/auth/verify-registration-otp", json={"email": email, "otp": otp})
    assert v.status_code == 201, v.text


def test_registration_validation_and_duplicate_rejection(auth_env):
    client, db, sent_emails, _ = auth_env

    # Reject non-Gmail
    bad_email = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob",
            "username": "bob_user",
            "email": "bob@yahoo.com",
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
    )
    assert bad_email.status_code == 422

    # Reject weak password
    weak_pw = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob",
            "username": "bob_user",
            "email": "bob@gmail.com",
            "password": "weak",
            "confirm_password": "weak",
        },
    )
    assert weak_pw.status_code == 422

    # Valid registration stores hashed OTP (not plaintext) and NO user yet
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Test",
            "username": "alice_sec",
            "email": "alice@gmail.com",
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
    )
    assert res.status_code == 200
    assert db[Collections.USERS].count_documents({}) == 0
    otp_plain = sent_emails[-1]["otp"]
    otp_doc = db[Collections.OTP_CODES].find_one({"email": "alice@gmail.com"})
    assert otp_doc is not None
    assert otp_doc["otp_hash"] != otp_plain

    # Verify creates user
    v = client.post(
        "/api/auth/verify-registration-otp",
        json={"email": "alice@gmail.com", "otp": otp_plain},
    )
    assert v.status_code == 201
    assert db[Collections.USERS].count_documents({"email": "alice@gmail.com"}) == 1

    # Duplicate email or username rejected
    dup_email = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Two",
            "username": "alice_other",
            "email": "alice@gmail.com",
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
    )
    assert dup_email.status_code == 409

    dup_user = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Two",
            "username": "ALICE_SEC",
            "email": "alice2@gmail.com",
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
    )
    assert dup_user.status_code == 409


def test_otp_attempts_expiry_cooldown_and_single_use(auth_env):
    client, db, sent_emails, _ = auth_env
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Otp Tester",
            "username": "otp_tester",
            "email": "otp@gmail.com",
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
    )
    assert res.status_code == 200
    first_otp = sent_emails[-1]["otp"]

    # Immediate resend blocked by 60s cooldown
    cooldown_res = client.post(
        "/api/auth/resend-otp",
        json={"purpose": "registration", "email": "otp@gmail.com"},
    )
    assert cooldown_res.status_code == 429

    # Move last_sent_at back -> resend succeeds & invalidates old OTP
    db[Collections.OTP_CODES].update_many(
        {"email": "otp@gmail.com"},
        {"$set": {"last_sent_at": utcnow() - timedelta(seconds=65)}},
    )
    resend_ok = client.post(
        "/api/auth/resend-otp",
        json={"purpose": "registration", "email": "otp@gmail.com"},
    )
    assert resend_ok.status_code == 200
    second_otp = sent_emails[-1]["otp"]

    # 5 wrong attempts invalidate the active OTP
    wrong = "000000" if second_otp != "000000" else "999999"
    for _ in range(5):
        bad = client.post(
            "/api/auth/verify-registration-otp",
            json={"email": "otp@gmail.com", "otp": wrong},
        )
        assert bad.status_code == 400
    # Even the correct OTP fails after lockout
    locked = client.post(
        "/api/auth/verify-registration-otp",
        json={"email": "otp@gmail.com", "otp": second_otp},
    )
    assert locked.status_code == 400

    # Re-issue & test expiry
    db[Collections.OTP_CODES].update_many(
        {"email": "otp@gmail.com"},
        {"$set": {"last_sent_at": utcnow() - timedelta(seconds=65)}},
    )
    assert (
        client.post(
            "/api/auth/resend-otp",
            json={"purpose": "registration", "email": "otp@gmail.com"},
        ).status_code
        == 200
    )
    third_otp = sent_emails[-1]["otp"]
    db[Collections.OTP_CODES].update_one(
        {"email": "otp@gmail.com", "is_used": False},
        {"$set": {"expires_at": utcnow() - timedelta(seconds=5)}},
    )
    expired = client.post(
        "/api/auth/verify-registration-otp",
        json={"email": "otp@gmail.com", "otp": third_otp},
    )
    assert expired.status_code == 400

    # Single-use check: old first OTP must fail
    if first_otp != third_otp:
        replay = client.post(
            "/api/auth/verify-registration-otp",
            json={"email": "otp@gmail.com", "otp": first_otp},
        )
        assert replay.status_code == 400


def test_login_csrf_language_and_logout(auth_env):
    client, db, sent_emails, _ = auth_env
    _register_and_verify(client, sent_emails)

    # Unauthenticated /me rejected
    assert client.get("/api/auth/me").status_code == 401

    # Wrong password returns generic 401
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "alice@gmail.com", "password": "WrongPassword!9"},
    )
    assert bad_login.status_code == 401
    assert "Invalid Gmail address or password" in bad_login.json()["error"]

    # Valid login sets cookies & never exposes password_hash
    ok = client.post(
        "/api/auth/login",
        json={"email": "alice@gmail.com", "password": "StrongPassword!1"},
    )
    assert ok.status_code == 200
    assert "cs_session" in client.cookies
    assert "cs_csrf" in client.cookies
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert "password_hash" not in me.json()
    assert me.json()["has_password"] is True

    # CSRF required for unsafe routes
    assert client.patch("/api/profile/language", json={"preferred_language": "hi"}).status_code == 403
    assert client.post("/api/auth/logout").status_code == 403

    # Valid CSRF updates language
    lang = client.patch(
        "/api/profile/language",
        json={"preferred_language": "mr"},
        headers=_csrf_headers(client),
    )
    assert lang.status_code == 200
    assert lang.json()["preferred_language"] == "mr"

    # Logout revokes session server-side
    logout = client.post("/api/auth/logout", headers=_csrf_headers(client))
    assert logout.status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_google_auth_username_step_and_safe_linking(auth_env):
    client, db, sent_emails, monkeypatch = auth_env
    _register_and_verify(client, sent_emails, email="existing@gmail.com", username="taken_name")

    # 1. Invalid token rejected
    def fail_verify(_token: str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google sign-in token is invalid or expired.",
        )

    monkeypatch.setattr("app.services.auth_service.verify_google_id_token", fail_verify)
    bad_g = client.post("/api/auth/google", json={"id_token": "x" * 30})
    assert bad_g.status_code == 401

    # 2. Email collision with password account MUST NOT auto-link
    monkeypatch.setattr(
        "app.services.auth_service.verify_google_id_token",
        lambda _t: VerifiedGoogleIdentity(
            sub="google-sub-collision", email="existing@gmail.com", full_name="Existing User"
        ),
    )
    collision = client.post("/api/auth/google", json={"id_token": "y" * 30})
    assert collision.status_code == 409

    # 3. First-time Google user requires unique username + separate OTP
    monkeypatch.setattr(
        "app.services.auth_service.verify_google_id_token",
        lambda _t: VerifiedGoogleIdentity(
            sub="google-sub-new-123", email="gnew@gmail.com", full_name="Google New"
        ),
    )
    ch = client.post("/api/auth/google", json={"id_token": "z" * 30})
    assert ch.status_code == 200
    body = ch.json()
    assert body["needs_username"] is True
    challenge_id = body["challenge_id"]
    g_otp = sent_emails[-1]["otp"]

    # Missing username rejected without burning OTP
    missing_u = client.post(
        "/api/auth/verify-google-otp",
        json={"challenge_id": challenge_id, "otp": g_otp},
    )
    assert missing_u.status_code == 400

    # Taken username rejected without burning OTP
    taken_u = client.post(
        "/api/auth/verify-google-otp",
        json={"challenge_id": challenge_id, "otp": g_otp, "username": "taken_name"},
    )
    assert taken_u.status_code == 409

    # Unique username + same OTP succeeds!
    ok_g = client.post(
        "/api/auth/verify-google-otp",
        json={"challenge_id": challenge_id, "otp": g_otp, "username": "google_hero"},
    )
    assert ok_g.status_code == 200
    assert ok_g.json()["user"]["username"] == "google_hero"
    assert ok_g.json()["user"]["has_password"] is False
    assert ok_g.json()["user"]["has_google"] is True

    # Password login must fail for Google-only account
    pw_fail = client.post(
        "/api/auth/login",
        json={"email": "gnew@gmail.com", "password": "AnyPassword!1"},
    )
    assert pw_fail.status_code == 401

    # 4. Returning Google user does NOT need username again
    db[Collections.OTP_CODES].update_many(
        {"email": "gnew@gmail.com"},
        {"$set": {"last_sent_at": utcnow() - timedelta(seconds=65)}},
    )
    ch2 = client.post("/api/auth/google", json={"id_token": "w" * 30})
    assert ch2.status_code == 200
    assert ch2.json()["needs_username"] is False
    ok_g2 = client.post(
        "/api/auth/verify-google-otp",
        json={"challenge_id": ch2.json()["challenge_id"], "otp": sent_emails[-1]["otp"]},
    )
    assert ok_g2.status_code == 200


def test_forgot_and_reset_password_revokes_sessions(auth_env):
    client, db, sent_emails, _ = auth_env
    _register_and_verify(client, sent_emails, email="resetme@gmail.com", username="reset_user")

    # Log in to create an active session
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "resetme@gmail.com", "password": "StrongPassword!1"},
        ).status_code
        == 200
    )
    assert client.get("/api/auth/me").status_code == 200

    # Unknown email returns same generic message (no enumeration)
    unknown = client.post("/api/auth/forgot-password", json={"email": "nobody@gmail.com"})
    known = client.post("/api/auth/forgot-password", json={"email": "resetme@gmail.com"})
    assert unknown.status_code == known.status_code == 200
    assert unknown.json()["message"] == known.json()["message"]

    otp = sent_emails[-1]["otp"]
    v = client.post(
        "/api/auth/verify-reset-otp",
        json={"email": "resetme@gmail.com", "otp": otp},
    )
    assert v.status_code == 200
    reset_token = v.json()["reset_token"]

    reset = client.post(
        "/api/auth/reset-password",
        json={
            "reset_token": reset_token,
            "new_password": "BrandNewPassword!2",
            "confirm_password": "BrandNewPassword!2",
        },
    )
    assert reset.status_code == 200

    # Reset token cannot be reused
    reuse = client.post(
        "/api/auth/reset-password",
        json={
            "reset_token": reset_token,
            "new_password": "AnotherPassword!3",
            "confirm_password": "AnotherPassword!3",
        },
    )
    assert reuse.status_code == 400

    # Old session must be revoked
    assert client.get("/api/auth/me").status_code == 401
    # Old password fails, new password works
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "resetme@gmail.com", "password": "StrongPassword!1"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "resetme@gmail.com", "password": "BrandNewPassword!2"},
        ).status_code
        == 200
    )


def test_multilingual_otp_email_templates():
    for lang in ("en", "hi", "mr"):
        subj, plain, html_body = render_otp_email("123456", "registration", lang)
        assert "CyberSentinel" in subj
        assert "123456" in plain
        assert "123456" in html_body
