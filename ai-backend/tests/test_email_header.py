from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from main import app as legacy_app
from app.main import app
from app.routers import scanners
from app.security import email_header_scan
from app.security.auth import get_current_user


@pytest.fixture
def client(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=6402)
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    email_header_scan._user_requests.clear()
    monkeypatch.setattr(
        scanners.settings,
        "trusted_email_authserv_ids",
        ["mx.trusted.example"],
    )
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)
    email_header_scan._user_requests.clear()


def test_valid_header_returns_parsed_sender_authentication_and_received_chain(client):
    raw_header = (
        "From: Example Sender <sender@example.com>\r\n"
        "To: recipient@example.net\r\n"
        "Subject: Quarterly update\r\n"
        "Reply-To: sender@example.com\r\n"
        "Return-Path: <bounce@example.com>\r\n"
        "Message-ID: <message@example.com>\r\n"
        "Received: from relay.example.net (8.8.8.8) by mx.example.net\r\n"
        "Authentication-Results: mx.trusted.example; spf=pass; dkim=pass; dmarc=pass"
    )

    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 200
    data = response.json()
    result = data["result"]
    assert data["success"] is True
    assert result["header_analysis"]["from"] == ["Example Sender <sender@example.com>"]
    assert result["sender_analysis"]["sender"]["domain"] == "example.com"
    assert result["authentication"]["spf"]["status"] == "PASS"
    assert result["authentication"]["dkim"]["status"] == "PASS"
    assert result["authentication"]["dmarc"]["status"] == "PASS"
    assert result["ip_analysis"]["observed_ips"][0]["address"] == "8.8.8.8"
    assert result["risk_score"] <= 100
    assert result["risk_level"] in {"LOW", "MEDIUM", "HIGH"}
    assert result["authentication"]["independent_verification"] == "NOT VERIFIED"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"header": "From: sender@example.com"},
        {"raw_header": 123},
        {"raw_header": "From: sender@example.com", "unexpected": True},
    ],
)
def test_email_header_request_requires_exact_raw_header_field(client, payload):
    response = client.post("/api/v1/scans/email/header", json=payload)

    assert response.status_code == 422
    assert response.json()["error"] == "Validation failed"
    details = response.json()["details"]
    assert all(detail["field"] is not None for detail in details)


@pytest.mark.parametrize("raw_header", ["", " \t ", "From: sender@example.com\n\nBody text"])
def test_empty_whitespace_or_body_content_is_rejected(client, raw_header):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 422


def test_oversized_header_is_rejected(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "X-Header: " + ("a" * 20_000)},
    )

    assert response.status_code == 422


def test_oversized_http_request_body_is_rejected(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "X-Header: " + ("a" * (300 * 1024))},
    )

    assert response.status_code == 413


@pytest.mark.parametrize(
    "raw_header",
    [
        "this is not a header",
        " continuation without a field",
        "Bad Field: value",
        "From: first@example.com\n\x00Subject: hidden",
    ],
)
def test_malformed_headers_are_rejected(client, raw_header):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 422


def test_duplicate_fields_are_preserved_and_flagged(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: first@example.com\n"
                "From: second@example.net\n"
                "Subject: One\n"
                "Subject: Two"
            )
        },
    )

    result = response.json()["result"]
    assert response.status_code == 200
    assert len(result["header_analysis"]["from"]) == 2
    codes = {finding["code"] for finding in result["findings"]}
    assert {"duplicate_from", "duplicate_subject"} <= codes


def test_simple_header_with_crlf_trailing_blank_line_is_accepted(client):
    raw_header = (
        "From: sender@example.com\r\n"
        "To: recipient@example.net\r\n"
        "Subject: Example\r\n"
        "\r\n"
    )

    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 200
    assert response.json()["result"]["header_analysis"]["subject"] == ["Example"]


def test_exact_security_test_header_is_accepted(client):
    raw_header = (
        "From: security@example.com\r\n"
        "To: user@example.net\r\n"
        "Subject: Security Test\r\n"
        "Date: Sun, 22 Nov 2026 10:30:00 +0000\r\n"
        "Message-ID: test123@example.com\r\n"
        "Return-Path: security@example.com\r\n"
        "Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass"
    )

    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["header_analysis"]["from"] == ["security@example.com"]
    assert result["header_analysis"]["to"] == ["user@example.net"]
    assert result["header_analysis"]["subject"] == ["Security Test"]
    assert result["header_analysis"]["message_id"] == ["test123@example.com"]
    assert result["header_analysis"]["return_path"] == ["security@example.com"]


def test_utf8_bom_before_first_header_is_accepted(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "\ufeffFrom: sender@example.com\nSubject: Example"},
    )

    assert response.status_code == 200
    assert response.json()["result"]["header_analysis"]["from"] == ["sender@example.com"]


def test_folded_authentication_results_is_preserved(client):
    raw_header = (
        "From: sender@example.com\n"
        "Authentication-Results: mx.trusted.example;\n"
        " spf=pass;\n"
        " dkim=pass;\n"
        " dmarc=pass"
    )

    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 200
    authentication = response.json()["result"]["authentication"]
    assert authentication["spf"]["status"] == "PASS"
    assert authentication["dkim"]["status"] == "PASS"
    assert authentication["dmarc"]["status"] == "PASS"


@pytest.mark.parametrize(
    "raw_header",
    [
        "From sender@example.com",
        "From : sender@example.com",
        "Bad Field: value",
        "From: sender@example.com\n\nBody text",
    ],
)
def test_malformed_headers_remain_rejected(client, raw_header):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": raw_header},
    )

    assert response.status_code == 422


def test_folded_header_is_unfolded_by_parser(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "From: sender@example.com\nSubject: Quarterly\n update"},
    )

    assert response.status_code == 200
    assert response.json()["result"]["header_analysis"]["subject"] == ["Quarterly update"]


@pytest.mark.parametrize(
    ("method", "reported", "expected"),
    [
        ("spf", "pass", "PASS"),
        ("spf", "fail", "FAIL"),
        ("spf", "none", "NONE"),
        ("dkim", "pass", "PASS"),
        ("dkim", "fail", "FAIL"),
        ("dkim", "none", "NONE"),
        ("dmarc", "pass", "PASS"),
        ("dmarc", "fail", "FAIL"),
        ("dmarc", "none", "NONE"),
    ],
)
def test_trusted_authentication_results_are_classified(client, method, reported, expected):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: sender@example.com\n"
                f"Authentication-Results: mx.trusted.example; {method}={reported}"
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["result"]["authentication"][method]["status"] == expected


def test_missing_authentication_is_none_not_failure(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "From: sender@example.com"},
    )

    authentication = response.json()["result"]["authentication"]
    assert all(authentication[method]["status"] == "NONE" for method in ("spf", "dkim", "dmarc"))
    assert not any(
        finding["code"].endswith("_reported_fail")
        for finding in response.json()["result"]["findings"]
    )


def test_forged_authentication_results_are_not_trusted(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: sender@example.com\n"
                "Authentication-Results: forged.example; spf=pass; dkim=pass; dmarc=pass"
            )
        },
    )

    authentication = response.json()["result"]["authentication"]
    assert all(
        authentication[method]["status"] == "NOT VERIFIED"
        for method in ("spf", "dkim", "dmarc")
    )
    assert all(
        authentication[method]["reported_result"] == "pass"
        for method in ("spf", "dkim", "dmarc")
    )


def test_trusted_authserv_must_be_explicitly_configured(client, monkeypatch):
    monkeypatch.setattr(scanners.settings, "trusted_email_authserv_ids", [])
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: sender@example.com\n"
                "Authentication-Results: mx.trusted.example; spf=pass"
            )
        },
    )

    report = response.json()["result"]["authentication"]["spf"]
    assert response.status_code == 200
    assert report["status"] == "NOT VERIFIED"
    assert report["reported_result"] == "pass"


def test_malformed_authentication_result_is_invalid(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: sender@example.com\n"
                "Authentication-Results: mx.trusted.example; spf=not-a-valid-result"
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["result"]["authentication"]["spf"]["status"] == "INVALID"


def test_conflicting_trusted_authentication_results_are_invalid(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: sender@example.com\n"
                "Authentication-Results: mx.trusted.example; spf=pass\n"
                "Authentication-Results: mx.trusted.example; spf=fail"
            )
        },
    )

    report = response.json()["result"]["authentication"]["spf"]
    assert response.status_code == 200
    assert report["status"] == "INVALID"
    assert "conflicting" in report["explanation"]


def test_ipv4_and_ipv6_received_addresses_are_extracted(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: sender@example.com\n"
                "Received: from relay (8.8.8.8) by mx.example\n"
                "Received: from edge ([IPv6:2001:4860:4860::8888]) by relay"
            )
        },
    )

    result = response.json()["result"]
    observed = {item["address"]: item for item in result["ip_analysis"]["observed_ips"]}
    assert response.status_code == 200
    assert observed["8.8.8.8"]["classification"] == "Public"
    assert observed["2001:4860:4860::8888"]["version"] == 6
    assert len(result["ip_analysis"]["received_hops"]) == 2
    assert "not independently attributable" in result["ip_analysis"]["trust_boundary"]


def test_documentation_range_address_is_classified_as_reserved(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "Received: from relay (203.0.113.8) by mx.example"},
    )

    assert response.status_code == 200
    assert response.json()["result"]["ip_analysis"]["observed_ips"][0]["classification"] == "Reserved"


def test_sender_and_reply_to_domain_mismatch_is_reported(client):
    response = client.post(
        "/api/v1/scans/email/header",
        json={
            "raw_header": (
                "From: Example Support <support@example.com>\n"
                "Reply-To: help@attacker.example\n"
                "Return-Path: <bounce@attacker.example>"
            )
        },
    )

    codes = {finding["code"] for finding in response.json()["result"]["findings"]}
    assert response.status_code == 200
    assert {"reply_to_domain_mismatch", "return_path_domain_mismatch"} <= codes


def test_email_header_endpoint_requires_authentication():
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as test_client:
            response = test_client.post(
                "/api/v1/scans/email/header",
                json={"raw_header": "From: sender@example.com"},
            )
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 401


def test_legacy_backend_entrypoint_exposes_the_same_authenticated_route(monkeypatch):
    previous_overrides = legacy_app.dependency_overrides.copy()
    legacy_app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=6403)
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    try:
        with TestClient(legacy_app) as test_client:
            response = test_client.post(
                "/api/v1/scans/email/header",
                json={"raw_header": "From: sender@example.com"},
            )
    finally:
        legacy_app.dependency_overrides.clear()
        legacy_app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 200
    assert response.json()["result"]["header_analysis"]["from"] == ["sender@example.com"]


def test_email_header_endpoint_rate_limits_user(client, monkeypatch):
    monkeypatch.setattr(email_header_scan, "EMAIL_HEADER_RATE_LIMIT", 1)

    first = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "From: first@example.com"},
    )
    second = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": "From: second@example.com"},
    )

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0


def test_unexpected_analyzer_error_returns_generic_http_500(client, monkeypatch):
    def fail_analysis(*_args, **_kwargs):
        raise RuntimeError("internal parser failure")

    monkeypatch.setattr(scanners, "analyze_email_header", fail_analysis)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.post(
            "/api/v1/scans/email/header",
            json={"raw_header": "From: sender@example.com"},
        )

    assert response.status_code == 500
    assert response.json()["error"] == "Internal server error"


def test_raw_header_content_is_not_logged(client, caplog):
    private_subject = "private-subject-should-not-be-logged"
    response = client.post(
        "/api/v1/scans/email/header",
        json={"raw_header": f"From: sender@example.com\nSubject: {private_subject}"},
    )

    assert response.status_code == 200
    assert private_subject not in caplog.text
