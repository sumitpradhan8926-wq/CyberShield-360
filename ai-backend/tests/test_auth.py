from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request
from sqlalchemy import create_engine, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.user import RefreshSession, User
from app.security.auth import hash_refresh_token
from app.routers import scanners
from app.security import auth_rate_limit


def request_from_ip(host: str) -> Request:
    return Request({
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/auth",
        "raw_path": b"/api/v1/auth",
        "query_string": b"",
        "headers": [],
        "client": (host, 54321),
        "server": ("testserver", 80),
    })


@pytest.fixture
def client(monkeypatch):
    auth_rate_limit.reset_auth_rate_limits()
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(settings, "jwt_secret_key", "test-only-secret-that-is-long-enough-123456")
    monkeypatch.setattr(settings, "jwt_expiration_minutes", 15)

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client, TestingSession
    auth_rate_limit.reset_auth_rate_limits()
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def register(client: TestClient, username: str = "analyst", email: str = "analyst@example.com"):
    return client.post(
        "/api/v1/auth/register",
        json={"username": username, "email": email, "password": "CorrectHorseBattery!42"},
    )


def login(client: TestClient, identifier: str = "analyst"):
    return client.post(
        "/api/v1/auth/login",
        json={"username_or_email": identifier, "password": "CorrectHorseBattery!42"},
    )


def test_registration_stores_argon2_hash_and_never_returns_it(client):
    test_client, session_factory = client
    response = register(test_client)

    assert response.status_code == 201
    assert response.json() == {
        "success": True,
        "message": "Registration request processed. Sign in if you have an account.",
    }
    with session_factory() as db:
        user = db.scalar(select(User).where(User.username == "analyst"))
        assert user is not None
        assert user.password_hash != "CorrectHorseBattery!42"
        assert user.password_hash.startswith("$argon2id$")


def test_duplicate_registration_is_rejected_without_account_enumeration(client):
    test_client, _ = client
    created = register(test_client)

    by_username = register(test_client, username="analyst", email="other@example.com")
    by_email = register(test_client, username="other", email="analyst@example.com")

    assert created.status_code == by_username.status_code == by_email.status_code == 201
    assert created.json() == by_username.json() == by_email.json()


def test_invalid_registration_input_is_rejected_without_logging_secrets(client, caplog):
    test_client, _ = client
    response = test_client.post(
        "/api/v1/auth/register",
        json={"username": "x", "email": "not-an-email", "password": "SensitivePasswordValue-123"},
    )

    assert response.status_code == 422
    assert "SensitivePasswordValue-123" not in response.text
    assert "SensitivePasswordValue-123" not in caplog.text


def test_login_accepts_username_or_email_and_rejects_bad_credentials(client):
    test_client, _ = client
    register(test_client)

    by_username = login(test_client)
    by_email = login(test_client, "ANALYST@EXAMPLE.COM")
    missing = test_client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "nobody", "password": "not-the-password"},
    )
    wrong_password = test_client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "analyst", "password": "wrong-password"},
    )

    assert by_username.status_code == by_email.status_code == 200
    assert by_username.json()["token_type"] == "bearer"
    assert by_username.json()["expires_in"] == 15 * 60
    assert missing.status_code == wrong_password.status_code == 401
    assert missing.json()["error"] == wrong_password.json()["error"]


def test_repeated_failed_logins_are_limited_across_different_identifiers(client, monkeypatch):
    test_client, _ = client
    monkeypatch.setattr(settings, "login_rate_limit", 2)
    monkeypatch.setattr(settings, "login_identifier_rate_limit", 20)

    first = test_client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "first-user", "password": "incorrect"},
    )
    second = test_client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "second-user", "password": "incorrect"},
    )
    blocked = test_client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "third-user", "password": "incorrect"},
    )

    assert first.status_code == second.status_code == 401
    assert first.json()["error"] == second.json()["error"] == "Invalid credentials."
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"].isdigit()
    assert "third-user" not in blocked.text


def test_login_identifier_limit_applies_across_source_ips(client, monkeypatch):
    _, session_factory = client
    monkeypatch.setattr(settings, "login_rate_limit", 20)
    monkeypatch.setattr(settings, "login_identifier_rate_limit", 1)

    with session_factory() as db:
        auth_rate_limit.enforce_login_rate_limit(
            request_from_ip("192.0.2.10"), "target", db
        )
        with pytest.raises(HTTPException) as limited:
            auth_rate_limit.enforce_login_rate_limit(
                request_from_ip("192.0.2.20"), "target", db
            )

    assert limited.value.status_code == 429
    assert limited.value.headers["Retry-After"]


def test_registration_rate_limits_automated_account_creation(client, monkeypatch):
    test_client, _ = client
    monkeypatch.setattr(settings, "registration_rate_limit", 2)
    monkeypatch.setattr(settings, "registration_identifier_rate_limit", 10)
    monkeypatch.setattr(settings, "registration_global_rate_limit", 10)

    first = register(test_client, "new-user-1", "new-user-1@example.com")
    second = register(test_client, "new-user-2", "new-user-2@example.com")
    blocked = register(test_client, "new-user-3", "new-user-3@example.com")

    assert first.status_code == second.status_code == 201
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"].isdigit()
    assert "new-user-3" not in blocked.text


def test_registration_identifier_limit_applies_across_source_ips(client, monkeypatch):
    _, session_factory = client
    monkeypatch.setattr(settings, "registration_rate_limit", 20)
    monkeypatch.setattr(settings, "registration_identifier_rate_limit", 1)
    monkeypatch.setattr(settings, "registration_global_rate_limit", 20)

    with session_factory() as db:
        auth_rate_limit.enforce_registration_rate_limit(
            request_from_ip("192.0.2.10"), "account", "stable@example.com", db
        )
        with pytest.raises(HTTPException) as limited:
            auth_rate_limit.enforce_registration_rate_limit(
                request_from_ip("192.0.2.20"),
                "different-name",
                "stable@example.com",
                db,
            )

    assert limited.value.status_code == 429


def test_registration_global_limit_covers_rotated_ips_and_identifiers(client, monkeypatch):
    _, session_factory = client
    monkeypatch.setattr(settings, "registration_rate_limit", 20)
    monkeypatch.setattr(settings, "registration_identifier_rate_limit", 20)
    monkeypatch.setattr(settings, "registration_global_rate_limit", 1)

    with session_factory() as db:
        auth_rate_limit.enforce_registration_rate_limit(
            request_from_ip("192.0.2.10"), "user-one", "one@example.com", db
        )
        with pytest.raises(HTTPException) as limited:
            auth_rate_limit.enforce_registration_rate_limit(
                request_from_ip("192.0.2.20"),
                "user-two",
                "two@example.com",
                db,
            )

    assert limited.value.status_code == 429


def test_auth_rate_limits_load_from_environment(monkeypatch):
    from app.config import Settings

    values = {
        "LOGIN_RATE_LIMIT": "7",
        "LOGIN_IDENTIFIER_RATE_LIMIT": "4",
        "LOGIN_RATE_WINDOW_SECONDS": "45",
        "REGISTRATION_RATE_LIMIT": "6",
        "REGISTRATION_IDENTIFIER_RATE_LIMIT": "2",
        "REGISTRATION_GLOBAL_RATE_LIMIT": "250",
        "REGISTRATION_RATE_WINDOW_SECONDS": "1800",
        "FILE_SCAN_RATE_LIMIT": "4",
        "FILE_SCAN_RATE_WINDOW_SECONDS": "90",
        "FILE_SCAN_MAX_CONCURRENCY": "3",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)

    configured = Settings.from_env()

    assert configured.login_rate_limit == 7
    assert configured.login_identifier_rate_limit == 4
    assert configured.login_rate_window_seconds == 45
    assert configured.registration_rate_limit == 6
    assert configured.registration_identifier_rate_limit == 2
    assert configured.registration_global_rate_limit == 250
    assert configured.registration_rate_window_seconds == 1800
    assert configured.file_scan_rate_limit == 4
    assert configured.file_scan_rate_window_seconds == 90
    assert configured.file_scan_max_concurrency == 3


def test_file_scan_rate_limit_is_persisted_and_user_scoped(client, monkeypatch):
    _, session_factory = client
    monkeypatch.setattr(settings, "file_scan_rate_limit", 1)

    with session_factory() as db:
        auth_rate_limit.enforce_file_scan_rate_limit(db, user_id=101)
    with session_factory() as db:
        with pytest.raises(HTTPException) as limited:
            auth_rate_limit.enforce_file_scan_rate_limit(db, user_id=101)
    with session_factory() as db:
        auth_rate_limit.enforce_file_scan_rate_limit(db, user_id=202)

    assert limited.value.status_code == 429


def test_legitimate_login_succeeds_after_rate_limit_window_expires(client, monkeypatch):
    test_client, _ = client
    register(test_client)
    monkeypatch.setattr(settings, "login_rate_limit", 1)
    monkeypatch.setattr(settings, "login_identifier_rate_limit", 1)
    monkeypatch.setattr(settings, "login_rate_window_seconds", 60)
    current_time = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    monkeypatch.setattr(auth_rate_limit, "utcnow", lambda: current_time[0])

    failed = test_client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "analyst", "password": "incorrect"},
    )
    blocked = login(test_client)
    current_time[0] += timedelta(seconds=61)
    successful = login(test_client)

    assert failed.status_code == 401
    assert blocked.status_code == 429
    assert successful.status_code == 200


def test_profile_requires_access_token_and_omits_password_hash(client):
    test_client, _ = client
    register(test_client)
    token_response = login(test_client).json()

    unauthenticated = test_client.get("/api/v1/users/me")
    authenticated = test_client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token_response['access_token']}"},
    )

    assert unauthenticated.status_code == 401
    assert authenticated.status_code == 200
    assert authenticated.json()["email"] == "analyst@example.com"
    assert "password_hash" not in authenticated.json()


def test_invalid_optional_token_is_not_treated_as_anonymous(client, monkeypatch):
    test_client, _ = client
    monkeypatch.setattr(
        scanners,
        "analyze_url",
        lambda url: {"risk_score": 0, "risk_level": "low"},
    )

    anonymous = test_client.post(
        "/api/v1/scans/phishing",
        json={"url": "https://example.test"},
    )
    invalid_token = test_client.post(
        "/api/v1/scans/phishing",
        json={"url": "https://example.test"},
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert anonymous.status_code == 200
    assert invalid_token.status_code == 401


def test_refresh_rotates_and_logout_revokes_refresh_token(client):
    test_client, session_factory = client
    register(test_client)
    original = login(test_client).json()

    refreshed = test_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": original["refresh_token"]}
    )
    replay = test_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": original["refresh_token"]}
    )
    assert refreshed.status_code == 200
    assert refreshed.json()["refresh_token"] != original["refresh_token"]
    assert replay.status_code == 401

    logged_out = test_client.post(
        "/api/v1/auth/logout", json={"refresh_token": refreshed.json()["refresh_token"]}
    )
    after_logout = test_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": refreshed.json()["refresh_token"]}
    )
    assert logged_out.status_code == 200
    assert after_logout.status_code == 401

    with session_factory() as db:
        stored = db.scalar(
            select(RefreshSession).where(
                RefreshSession.token_hash == hash_refresh_token(refreshed.json()["refresh_token"])
            )
        )
        assert stored is not None
        assert stored.token_hash != refreshed.json()["refresh_token"]
        assert stored.token_hash == hash_refresh_token(refreshed.json()["refresh_token"])


def test_expired_refresh_token_is_rejected(client):
    test_client, session_factory = client
    register(test_client)
    token = login(test_client).json()["refresh_token"]
    with session_factory() as db:
        stored = db.scalar(
            select(RefreshSession).where(RefreshSession.token_hash == hash_refresh_token(token))
        )
        assert stored is not None
        stored.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()

    response = test_client.post("/api/v1/auth/refresh", json={"refresh_token": token})

    assert response.status_code == 401


def test_refresh_rejects_missing_or_malformed_refresh_tokens(client):
    test_client, _ = client

    missing = test_client.post("/api/v1/auth/refresh", json={})
    malformed = test_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": "too-short"}
    )

    assert missing.status_code == 422
    assert malformed.status_code == 422
    assert "too-short" not in malformed.text


def test_expired_access_token_is_rejected(client, monkeypatch):
    test_client, _ = client
    register(test_client)
    token_response = login(test_client).json()
    expired = jwt.encode(
        {
            "sub": "1",
            "role": "user",
            "iat": datetime.now(timezone.utc) - timedelta(minutes=10),
            "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
            "type": "access",
        },
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )

    response = test_client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {expired}"}
    )

    assert token_response["access_token"]
    assert response.status_code == 401
    assert "expired" in response.json()["error"].lower()


def test_user_cannot_access_admin_only_route(client):
    test_client, _ = client
    register(test_client)
    token = login(test_client).json()["access_token"]

    response = test_client.get(
        "/api/v1/users/admin-check", headers={"Authorization": f"Bearer {token}"}
    )

    assert response.status_code == 403


def test_database_unavailable_returns_safe_service_error(client):
    test_client, _ = client

    def unavailable_db():
        class BrokenSession:
            def scalar(self, statement):
                raise OperationalError("SELECT", {}, RuntimeError("private database connection detail"))

            def rollback(self):
                pass

            def close(self):
                pass

        yield BrokenSession()

    app.dependency_overrides[get_db] = unavailable_db
    response = register(test_client)

    assert response.status_code == 503
    assert "temporarily unavailable" in response.json()["error"].lower()
    assert "private database" not in response.text.lower()