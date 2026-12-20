from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.db.session import get_db
from app.main import app
from app.routers import scanners
from app.security import passwords
from app.security.auth import get_current_user
from main import app as legacy_app


@pytest.fixture
def client(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=7351)
    passwords._user_requests.clear()
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)
    passwords._user_requests.clear()


def test_common_password_is_flagged_and_score_is_low(client):
    response = client.post(
        "/api/v1/scans/password",
        json={"password": "Password123"},
    )

    result = response.json()["result"]
    assert response.status_code == 200
    assert result["strength"] == "weak"
    assert result["score"] <= 35
    assert "common_password" in {finding["code"] for finding in result["findings"]}


def test_predictable_weak_password_is_flagged(client):
    response = client.post(
        "/api/v1/scans/password",
        json={"password": "abcd1234"},
    )

    result = response.json()["result"]
    assert response.status_code == 200
    assert result["strength"] == "weak"
    assert {"short_length", "predictable_sequence"} <= {
        finding["code"] for finding in result["findings"]
    }


def test_long_passphrase_receives_estimate_and_recommendations(client):
    passphrase = "violet valley green rocket meadow"
    response = client.post(
        "/api/v1/scans/password",
        json={"password": passphrase},
    )

    result = response.json()["result"]
    assert response.status_code == 200
    assert result["password_length"] == len(passphrase)
    assert result["strength"] == "strong"
    assert result["entropy_estimate"]["theoretical_bits"] > 0
    assert "upper-bound" in result["entropy_estimate"]["assumptions"]
    assert result["recommendations"]
    assert result["summary"]


def test_oversized_password_request_has_correct_error_message(client):
    payload = b'{"password":"' + b"x" * (32 * 1024) + b'"}'
    response = client.post(
        "/api/v1/scans/password",
        content=payload,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["error"] == (
        "Password analysis request exceeds the maximum request size."
    )


def test_unicode_password_uses_code_points_and_non_ascii_estimate(client):
    password = "Pässphrase-🔐-Éclair"
    response = client.post(
        "/api/v1/scans/password",
        json={"password": password},
    )

    result = response.json()["result"]
    assert response.status_code == 200
    assert result["password_length"] == len(password)
    assert result["entropy_estimate"]["character_pool_size_assumption"] > 0


@pytest.mark.parametrize(
    "password",
    ["", None, 12345, ["not", "a", "string"]],
)
def test_empty_or_invalid_password_input_is_rejected(client, password):
    response = client.post(
        "/api/v1/scans/password",
        json={"password": password},
    )

    assert response.status_code == 422


def test_extra_request_fields_are_rejected(client):
    response = client.post(
        "/api/v1/scans/password",
        json={"password": "synthetic-test-value", "debug": True},
    )

    assert response.status_code == 422


def test_maximum_password_length_is_accepted(client):
    response = client.post(
        "/api/v1/scans/password",
        json={"password": "A" * passwords.PASSWORD_MAX_LENGTH},
    )

    assert response.status_code == 200
    assert response.json()["result"]["password_length"] == passwords.PASSWORD_MAX_LENGTH


def test_password_over_maximum_length_is_rejected(client):
    marker = "synthetic-over-limit-marker-"
    response = client.post(
        "/api/v1/scans/password",
        json={"password": marker + "A" * passwords.PASSWORD_MAX_LENGTH},
    )

    assert response.status_code == 422
    assert marker not in response.text


def test_large_request_body_is_rejected(client):
    response = client.post(
        "/api/v1/scans/password",
        json={"password": "A" * (40 * 1024)},
    )

    assert response.status_code == 413


def test_endpoint_requires_authentication():
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as test_client:
            response = test_client.post(
                "/api/v1/scans/password",
                json={"password": "synthetic-test-value"},
            )
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 401


def test_endpoint_rate_limits_authenticated_users(client, monkeypatch):
    monkeypatch.setattr(passwords, "PASSWORD_RATE_LIMIT", 1)

    first = client.post(
        "/api/v1/scans/password",
        json={"password": "first-synthetic-value"},
    )
    second = client.post(
        "/api/v1/scans/password",
        json={"password": "second-synthetic-value"},
    )

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert second.headers["Cache-Control"] == "no-store"


def test_password_is_not_returned_logged_or_persisted(client, monkeypatch, caplog):
    marker = "synthetic-secret-marker-7d4a"

    def database_access_is_forbidden():
        raise AssertionError("Password analysis must not access the database.")

    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_db] = database_access_is_forbidden
    monkeypatch.setattr(
        scanners.settings,
        "trusted_email_authserv_ids",
        [],
    )
    try:
        response = client.post(
            "/api/v1/scans/password",
            json={"password": marker},
        )
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert marker not in response.text
    assert marker not in caplog.text


def test_legacy_backend_entrypoint_exposes_authenticated_password_route():
    previous_overrides = legacy_app.dependency_overrides.copy()
    legacy_app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=7352)
    try:
        with TestClient(legacy_app) as test_client:
            response = test_client.post(
                "/api/v1/scans/password",
                json={"password": "synthetic-legacy-check"},
            )
    finally:
        legacy_app.dependency_overrides.clear()
        legacy_app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 200
    assert response.json()["result"]["password_length"] == len("synthetic-legacy-check")
