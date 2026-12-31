from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import Collections
from app.core.indexes import get_index_specs
from app.main import create_app


def test_health_reports_connected_when_ping_succeeds(monkeypatch):
    monkeypatch.setattr("app.api.health.ping_db", lambda: (True, None))
    monkeypatch.setattr(
        "app.api.health.summarize_indexes",
        lambda _db: {name: ["_id_", "idx_mock"] for name in Collections.ALL},
    )
    monkeypatch.setattr("app.api.health.get_db", lambda: object())

    client = TestClient(create_app())
    res = client.get("/api/health")

    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database_engine"] == "mongodb"
    assert body["database_status"] == "connected"
    assert body["collections_ready"] is True
    assert "mongodb_uri" not in body


def test_health_reports_503_when_mongodb_unreachable(monkeypatch):
    monkeypatch.setattr("app.api.health.ping_db", lambda: (False, "ServerSelectionTimeoutError"))

    client = TestClient(create_app())
    res = client.get("/api/health")

    assert res.status_code == 503
    body = res.json()
    assert body["status"] == "degraded"
    assert body["database_engine"] == "mongodb"
    assert body["database_status"] == "disconnected"
    assert body["collections_ready"] is False


def test_index_specs_cover_all_collections_and_ttl_policies():
    specs = get_index_specs()
    assert set(specs.keys()) == set(Collections.ALL)

    user_index_names = {idx.document["name"] for idx in specs[Collections.USERS]}
    assert "uq_users_email" in user_index_names
    assert "uq_users_username_lower" in user_index_names
    assert "uq_users_google_sub" in user_index_names

    for ttl_col in (Collections.PENDING_AUTH, Collections.OTP_CODES, Collections.SESSIONS):
        ttl_indexes = [
            idx for idx in specs[ttl_col] if idx.document.get("expireAfterSeconds") == 0
        ]
        assert len(ttl_indexes) == 1, f"Expected TTL index on {ttl_col}"


def test_settings_uses_mongodb_defaults_and_hides_secrets_in_repr():
    s = Settings(_env_file=None, session_secret="super-secret-value", smtp_password="smtp-password")
    assert s.mongodb_db_name == "cybersentinel"
    assert s.scan_retention_days == 90
    assert "super-secret-value" not in repr(s)
    assert "smtp-password" not in repr(s)
