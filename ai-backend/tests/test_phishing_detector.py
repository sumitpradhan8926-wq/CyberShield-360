import pytest
from fastapi.testclient import TestClient
from types import SimpleNamespace

from app.routers import scanners
from app.routers.scanners import analyze_url
from app.security.auth import get_optional_current_user
from app.main import app

client = TestClient(app)


def test_analyze_url_marks_plain_https_domain_safe():
    result = analyze_url("https://example.com")

    assert result["risk_score"] == 0
    assert result["risk_level"] == "Safe"
    assert result["indicators"] == []


@pytest.mark.parametrize("url", ["example.com", "localhost", "192.0.2.10"])
def test_analyze_url_accepts_supported_host_shorthand(url):
    assert analyze_url(url)["url"] == url


def test_analyze_url_reports_missing_https():
    result = analyze_url("http://example.com")

    assert result["risk_score"] == 15
    assert result["risk_level"] == "Safe"
    assert result["indicators"] == [
        {
            "type": "https_absent",
            "reason": (
                "The URL does not use HTTPS; its connection would not be protected by HTTPS."
            ),
        }
    ]


def test_analyze_url_classifies_keyword_subdomain_as_suspicious():
    result = analyze_url("https://login.example.com")

    assert result["risk_score"] == 25
    assert result["risk_level"] == "Suspicious"
    assert {indicator["type"] for indicator in result["indicators"]} == {
        "suspicious_keywords",
        "suspicious_subdomain",
    }


def test_analyze_url_detects_suspicious_indicators():
    result = analyze_url("http://192.0.2.10/login@account.example")
    indicator_types = {indicator["type"] for indicator in result["indicators"]}

    assert result["risk_score"] == 80
    assert result["risk_level"] == "High Risk"
    assert indicator_types == {
        "https_absent",
        "ip_address",
        "at_symbol",
        "suspicious_keywords",
    }
    assert all(indicator["reason"] for indicator in result["indicators"])


def test_analyze_url_detects_shortener_and_suspicious_subdomain():
    result = analyze_url("https://verify-login.bit.ly/reset")
    indicator_types = {indicator["type"] for indicator in result["indicators"]}

    assert indicator_types == {
        "url_shortener",
        "suspicious_keywords",
        "suspicious_subdomain",
    }
    assert result["risk_score"] == 50
    assert result["risk_level"] == "High Risk"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "not a url",
        "not-a-url",
        "http://not-a-url",
        "ftp://example.com",
        "https:/example.com",
        "http://999.999.999.999",
    ],
)
def test_analyze_url_rejects_invalid_urls(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_phishing_endpoint_returns_heuristic_analysis():
    response = client.post(
        "/api/v1/scans/phishing",
        json={"url": "http://192.0.2.10/login"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["result"]["risk_level"] == "High Risk"
    assert "not visited" in body["result"]["message"]


def test_phishing_endpoint_rejects_invalid_url():
    response = client.post(
        "/api/v1/scans/phishing",
        json={"url": "not a url"},
    )

    assert response.status_code == 422
    assert response.json()["error"]


def test_phishing_endpoint_rejects_oversized_request_body():
    payload = (
        b'{"url":"https://example.test","ignored":"'
        + b"x" * (16 * 1024)
        + b'"}'
    )
    response = client.post(
        "/api/v1/scans/phishing",
        content=payload,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["error"] == (
        "Phishing scan request exceeds the maximum request size."
    )


def test_phishing_endpoint_rejects_unqualified_host_without_persisting(monkeypatch):
    monkeypatch.setitem(
        app.dependency_overrides,
        get_optional_current_user,
        lambda: SimpleNamespace(id=1234),
    )

    def fail_if_saved(*args, **kwargs):
        pytest.fail("Invalid URLs must not be persisted.")

    monkeypatch.setattr(scanners, "save_scan", fail_if_saved)
    response = client.post(
        "/api/v1/scans/phishing",
        json={"url": "not-a-url"},
    )

    assert response.status_code == 422
    assert "fully qualified domain name" in response.json()["error"]
