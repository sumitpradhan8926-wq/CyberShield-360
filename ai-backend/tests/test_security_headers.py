from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


def test_api_responses_include_security_headers(monkeypatch):
    monkeypatch.setattr(settings, "env", "development")

    with TestClient(app) as client:
        response = client.get("/")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert "strict-transport-security" not in response.headers


def test_production_responses_enable_hsts(monkeypatch):
    monkeypatch.setattr(settings, "env", "production")

    with TestClient(app) as client:
        response = client.get("/")

    assert response.headers["strict-transport-security"] == "max-age=31536000"
