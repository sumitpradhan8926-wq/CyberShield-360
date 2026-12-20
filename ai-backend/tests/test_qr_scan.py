from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import scanners
from app.security import qr_scan
from app.security.auth import get_current_user


@pytest.fixture
def client(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=9123)
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)


def test_normal_text_has_no_suspicious_indicators(client):
    response = client.post("/api/v1/scans/qr", json={"content": "Hello from a QR code"})

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["content_type"] == "Text"
    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["findings"][0]["code"] == "no_suspicious_indicators"
    assert "not a guarantee" in result["summary"]


def test_https_url_is_parsed_without_being_fetched(client):
    response = client.post("/api/v1/scans/qr", json={"content": "https://example.com/"})

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["is_url"] is True
    assert result["normalized_url"] == "https://example.com/"
    assert result["risk_level"] == "LOW"
    assert result["findings"][0]["code"] == "no_suspicious_indicators"


def test_suspicious_http_url_reports_insecure_transport_and_keywords(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "http://verify-account.example/login"},
    )

    result = response.json()["result"]
    codes = {finding["code"] for finding in result["findings"]}
    assert response.status_code == 200
    assert result["risk_level"] == "MEDIUM"
    assert {"insecure_http", "suspicious_keywords"} <= codes
    assert all(finding["reason"] for finding in result["findings"])


def test_ip_based_url_is_flagged(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "https://192.0.2.10/signin"},
    )

    result = response.json()["result"]
    assert "ip_address_host" in {finding["code"] for finding in result["findings"]}
    assert result["risk_score"] >= 25


def test_non_public_ip_url_is_not_offered_as_a_link(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "https://127.0.0.1/admin"},
    )

    result = response.json()["result"]
    assert result["is_url"] is True
    assert result["normalized_url"] is None
    assert "non_public_ip_host" in {finding["code"] for finding in result["findings"]}


def test_shortener_url_is_flagged_by_exact_hostname(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "https://bit.ly/abc123"},
    )

    result = response.json()["result"]
    assert result["risk_level"] == "MEDIUM"
    assert "url_shortener" in {finding["code"] for finding in result["findings"]}


@pytest.mark.parametrize("content", ["javascript:alert(1)", "data:text/html,<script>"])
def test_dangerous_uri_schemes_are_high_risk(client, content):
    response = client.post("/api/v1/scans/qr", json={"content": content})

    result = response.json()["result"]
    assert response.status_code == 200
    assert result["risk_level"] == "HIGH"
    assert result["normalized_url"] is None
    assert "dangerous_scheme" in {finding["code"] for finding in result["findings"]}


def test_unsupported_scheme_is_reported(client):
    response = client.post("/api/v1/scans/qr", json={"content": "ftp://example.com/file"})

    result = response.json()["result"]
    assert result["content_type"] == "Unsupported URI"
    assert result["risk_level"] == "MEDIUM"
    assert result["findings"][0]["code"] == "unsupported_scheme"


def test_malformed_http_url_is_flagged_without_a_clickable_url(client):
    response = client.post("/api/v1/scans/qr", json={"content": "https://"})

    result = response.json()["result"]
    assert result["content_type"] == "Invalid URL"
    assert result["risk_level"] == "HIGH"
    assert result["normalized_url"] is None
    assert result["findings"][0]["code"] == "invalid_url"


def test_invalid_numeric_ip_like_hostname_is_not_clickable(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "https://999.999.999.999/"},
    )

    result = response.json()["result"]
    assert result["content_type"] == "Invalid URL"
    assert result["normalized_url"] is None
    assert result["findings"][0]["code"] == "invalid_url"


@pytest.mark.parametrize("content", ["", "   "])
def test_empty_or_whitespace_content_is_rejected(client, content):
    response = client.post("/api/v1/scans/qr", json={"content": content})

    assert response.status_code == 422


def test_invalid_content_type_is_rejected(client):
    response = client.post("/api/v1/scans/qr", json={"content": 123})

    assert response.status_code == 422


def test_control_characters_are_rejected(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "normal\u0000text"},
    )

    assert response.status_code == 422


def test_maximum_content_length_is_accepted(client):
    content = "x" * 10_000

    response = client.post("/api/v1/scans/qr", json={"content": content})

    assert response.status_code == 200
    assert response.json()["result"]["content_length"] == 10_000


def test_content_over_maximum_length_is_rejected(client):
    response = client.post(
        "/api/v1/scans/qr",
        json={"content": "x" * 10_001},
    )

    assert response.status_code == 422


def test_qr_endpoint_requires_authentication():
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as test_client:
            response = test_client.post(
                "/api/v1/scans/qr",
                json={"content": "test"},
            )
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 401


def test_qr_endpoint_rate_limits_authenticated_users(client, monkeypatch):
    qr_scan._user_requests.clear()
    monkeypatch.setattr(qr_scan, "QR_RATE_LIMIT", 1)

    first = client.post("/api/v1/scans/qr", json={"content": "first"})
    second = client.post("/api/v1/scans/qr", json={"content": "second"})

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
