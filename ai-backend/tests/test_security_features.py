from fastapi.testclient import TestClient

from app.routers import scanners
from app.security.passwords import analyze_password
from app.security.port_scan import is_authorized_target
from app.security import port_scan
from app.security.auth import get_current_user
from types import SimpleNamespace
from main import app

client = TestClient(app)


def test_weak_password_detected():
    result = analyze_password("Password123")
    assert result["score"] < 75
    assert result["strength"] in {"weak", "medium", "strong"}
    assert any("common" in rec.lower() or "length" in rec.lower() for rec in result["recommendations"])


def test_password_strength_accepts_complex_password():
    result = analyze_password("!Cyb3r@Shield#2026")
    assert result["score"] >= 80
    assert result["strength"] in {"strong", "excellent"}


def test_localhost_target_is_blocked(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", False)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    assert is_authorized_target("localhost") is False
    assert is_authorized_target("127.0.0.1") is False


def test_private_target_blocked():
    assert is_authorized_target("192.168.1.10") is False
    assert is_authorized_target("10.0.0.2") is False
    assert is_authorized_target("169.254.10.10") is False


def test_port_scan_endpoint_requires_authentication():
    response = client.post(
        "/api/v1/scans/port",
        json={"target": "localhost", "ports": [80], "timeout": 1.0},
    )
    assert response.status_code == 401


def test_port_scan_endpoint_rejects_non_allowlisted_target(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=82004)
    monkeypatch.setattr(scanners.settings, "allowed_scan_hosts", ["scanner.example.test"])
    try:
        response = client.post(
            "/api/v1/scans/port",
            json={"target": "192.168.1.10", "ports": [80], "timeout": 1.0},
        )
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 403
    assert "not in" in response.json()["detail"].lower()
