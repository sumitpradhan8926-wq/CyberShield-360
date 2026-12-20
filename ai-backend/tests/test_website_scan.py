import asyncio
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import certifi
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.routers import scanners
from app.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.user import User
from app.security import website_scan, website_scan_limits
from app.security.auth import get_current_user
from app.security.website_scan import (
    CONNECTION_TIMEOUT_SECONDS,
    READ_TIMEOUT_SECONDS,
    MAX_RESPONSE_HEADER_BYTES,
    UnsafeWebsiteTarget,
    WebsiteTarget,
    WebsiteScanError,
    ConnectionTimeout,
    DNSResolutionTimeout,
    HTTPTimeout,
    _request_once,
    _read_response_headers,
    _security_header_results,
    _certificate_details,
    _create_tls_context,
    analyze_website,
    parse_website_url,
)
from main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def website_route_dependencies(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=90001)
    app.dependency_overrides[get_db] = lambda: None
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    website_scan_limits._user_requests.clear()
    monkeypatch.setattr(
        website_scan_limits,
        "_scan_slots",
        threading.BoundedSemaphore(website_scan_limits.WEBSITE_SCAN_MAX_CONCURRENCY),
    )
    yield
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)
    website_scan_limits._user_requests.clear()


@pytest.fixture
def website_auth_client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    testing_session = sessionmaker(bind=engine, expire_on_commit=False)
    secret = "website-test-secret-that-is-at-least-32-characters"
    monkeypatch.setattr(settings, "jwt_secret_key", secret)
    monkeypatch.setattr(settings, "jwt_algorithm", "HS256")

    def override_get_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides[get_db] = override_get_db

    with testing_session() as db:
        user = User(
            username="website-auth-user",
            email="website-auth@example.com",
            password_hash="test-hash",
            role="user",
            is_active=True,
        )
        second_user = User(
            username="website-auth-user-2",
            email="website-auth-2@example.com",
            password_hash="test-hash",
            role="user",
            is_active=True,
        )
        db.add_all([user, second_user])
        db.commit()
        db.refresh(user)
        db.refresh(second_user)
        user_id = int(user.id)
        second_user_id = int(second_user.id)

    def issue_token(expires_at=None, token_user_id=None):
        now = datetime.now(timezone.utc)
        return jwt.encode(
            {
                "sub": str(token_user_id or user_id),
                "role": "user",
                "iat": now,
                "exp": expires_at or now + timedelta(minutes=5),
                "type": "access",
            },
            secret,
            algorithm="HS256",
        )

    try:
        with TestClient(app) as test_client:
            yield test_client, issue_token, user_id, second_user_id
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)
        Base.metadata.drop_all(engine)
        engine.dispose()


def _valid_certificate(hostname):
    return {
        "enabled": True,
        "valid": True,
        "hostname": hostname,
        "issuer": "Test CA",
        "subject": f"CN={hostname}",
        "expires": "2030-01-01T00:00:00+00:00",
        "days_remaining": 1200,
        "error": None,
    }


def _complete_response(target, addresses, status_code=200, headers=None, method="HEAD"):
    return {
        "url": target.url,
        "status_code": status_code,
        "method": method,
        "http_version": "1.1",
        "headers": headers or {},
        "ip_address": addresses[0],
        "ssl": _valid_certificate(target.hostname) if target.scheme == "https" else None,
    }


def _successful_analysis():
    return {
        "risk_score": 0,
        "risk_level": "LOW",
        "security_analysis": {
            "risk_score": 0,
            "risk_level": "Low",
            "findings": [],
        },
        "ssl": {},
        "security_headers": {},
        "server": {},
        "redirects": [],
    }


def test_website_endpoint_requires_authenticated_user(website_auth_client, monkeypatch):
    test_client, issue_token, _, _ = website_auth_client
    calls = []

    async def successful_scan(url):
        calls.append(url)
        return _successful_analysis()

    monkeypatch.setattr(scanners, "analyze_website", successful_scan)
    response = test_client.post(
        "/api/v1/scans/website",
        headers={"Authorization": f"Bearer {issue_token()}"},
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    assert response.json()["history_persisted"] is True
    assert calls == ["https://example.com"]


def test_website_endpoint_rejects_missing_invalid_and_expired_credentials(
    website_auth_client,
    monkeypatch,
):
    test_client, issue_token, _, _ = website_auth_client
    monkeypatch.setattr(
        scanners,
        "analyze_website",
        lambda _url: pytest.fail("Authentication must happen before scanning."),
    )
    expired = issue_token(
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)
    )

    missing = test_client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )
    invalid = test_client.post(
        "/api/v1/scans/website",
        headers={"Authorization": "Bearer not-a-valid-token"},
        json={"url": "https://example.com"},
    )
    expired_response = test_client.post(
        "/api/v1/scans/website",
        headers={"Authorization": f"Bearer {expired}"},
        json={"url": "https://example.com"},
    )

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert expired_response.status_code == 401


def test_website_rate_limit_is_per_user(website_auth_client, monkeypatch):
    test_client, issue_token, _, second_user_id = website_auth_client
    monkeypatch.setattr(website_scan_limits, "WEBSITE_SCAN_RATE_LIMIT", 1)

    async def successful_scan(_url):
        return _successful_analysis()

    monkeypatch.setattr(scanners, "analyze_website", successful_scan)
    first = test_client.post(
        "/api/v1/scans/website",
        headers={"Authorization": f"Bearer {issue_token()}"},
        json={"url": "https://example.com"},
    )
    limited = test_client.post(
        "/api/v1/scans/website",
        headers={"Authorization": f"Bearer {issue_token()}"},
        json={"url": "https://example.com"},
    )
    other_user = test_client.post(
        "/api/v1/scans/website",
        headers={
            "Authorization": f"Bearer {issue_token(token_user_id=second_user_id)}"
        },
        json={"url": "https://example.com"},
    )

    assert first.status_code == 200
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0
    assert other_user.status_code == 200


def test_website_global_concurrency_limit_rejects_parallel_request(
    website_auth_client,
    monkeypatch,
):
    test_client, issue_token, _, _ = website_auth_client
    monkeypatch.setattr(
        website_scan_limits,
        "_scan_slots",
        threading.BoundedSemaphore(1),
    )
    scan_started = threading.Event()
    release_scan = threading.Event()

    async def blocked_scan(_url):
        scan_started.set()
        await asyncio.to_thread(release_scan.wait, 5)
        return _successful_analysis()

    monkeypatch.setattr(scanners, "analyze_website", blocked_scan)
    headers = {"Authorization": f"Bearer {issue_token()}"}
    request_data = {"url": "https://example.com"}

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            first_request = executor.submit(
                test_client.post,
                "/api/v1/scans/website",
                headers=headers,
                json=request_data,
            )
            assert scan_started.wait(3)
            with TestClient(app) as competing_client:
                concurrent_response = competing_client.post(
                    "/api/v1/scans/website",
                    headers=headers,
                    json=request_data,
                )
            assert concurrent_response.status_code == 503
            assert concurrent_response.headers["Retry-After"] == "1"
            release_scan.set()
            first_response = first_request.result(timeout=5)
    finally:
        release_scan.set()

    assert first_response.status_code == 200


def test_parse_website_url_defaults_to_https_and_only_standard_ports():
    target = parse_website_url("example.com/path")

    assert target.url == "https://example.com/path"
    assert target.port == 443

    with pytest.raises(UnsafeWebsiteTarget, match="standard HTTP"):
        parse_website_url("https://example.com:8443")


def test_tls_context_uses_certifi_and_keeps_certificate_checks_enabled():
    context = _create_tls_context()

    assert certifi.where().endswith("cacert.pem")
    assert context.cert_store_stats()["x509_ca"] > 0
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_valid_certificate_details_include_expiry():
    expiry = datetime.now(timezone.utc) + timedelta(days=40)

    class ValidCertificate:
        def getpeercert(self):
            return {
                "issuer": ((("commonName", "Test CA"),),),
                "subject": ((("commonName", "example.com"),),),
                "notAfter": expiry.strftime("%b %d %H:%M:%S %Y GMT"),
            }

    result = _certificate_details(ValidCertificate(), "example.com")

    assert result["valid"] is True
    assert result["hostname"] == "example.com"
    assert result["issuer"] == "commonName=Test CA"
    assert result["expires"] is not None
    assert result["days_remaining"] in {39, 40}


def test_https_request_uses_verified_context_and_pinned_hostname(monkeypatch):
    captured = {}
    expiry = datetime.now(timezone.utc) + timedelta(days=40)

    class ValidCertificate:
        def getpeercert(self):
            return {
                "issuer": (),
                "subject": (),
                "notAfter": expiry.strftime("%b %d %H:%M:%S %Y GMT"),
            }

    class ResponseReader:
        def __init__(self):
            self.lines = [
                b"HTTP/1.1 200 OK\r\n",
                b"Server: Test\r\n",
                b"\r\n",
            ]

        async def readline(self):
            return self.lines.pop(0)

    class ResponseWriter:
        def get_extra_info(self, name):
            return ValidCertificate() if name == "ssl_object" else None

        def write(self, request):
            captured["request"] = request

        async def drain(self):
            return None

        def close(self):
            return None

        async def wait_closed(self):
            return None

    async def open_connection(host, port, **kwargs):
        captured.update({"host": host, "port": port, **kwargs})
        return ResponseReader(), ResponseWriter()

    monkeypatch.setattr(website_scan.asyncio, "open_connection", open_connection)

    target = parse_website_url("https://example.com")
    response = asyncio.run(_request_once(target, ["93.184.216.34"]))

    assert captured["host"] == "93.184.216.34"
    assert captured["port"] == 443
    assert captured["server_hostname"] == "example.com"
    assert captured["ssl"].verify_mode == ssl.CERT_REQUIRED
    assert captured["ssl"].check_hostname is True
    assert response["ssl"]["valid"] is True


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://10.0.0.1",
        "http://192.168.1.1",
        "http://169.254.169.254",
        "http://localhost",
        "https://[::1]",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
    ],
)
def test_website_endpoint_blocks_non_public_ip_addresses(url, monkeypatch):
    async def unexpected_request(*args, **kwargs):
        raise AssertionError("Blocked destinations must never be contacted.")

    monkeypatch.setattr(website_scan, "_request_once", unexpected_request)

    response = client.post("/api/v1/scans/website", json={"url": url})

    assert response.status_code == 400
    assert "non-public" in response.json()["detail"]


def test_website_endpoint_blocks_dns_resolution_to_private_address(monkeypatch):
    async def resolve_to_private_target(target):
        raise UnsafeWebsiteTarget(
            "The hostname resolves to a non-public IP address; the request was blocked."
        )

    async def unexpected_request(*args, **kwargs):
        raise AssertionError("A private DNS result must never be contacted.")

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_to_private_target
    )
    monkeypatch.setattr(website_scan, "_request_once", unexpected_request)

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://public-looking.example"},
    )

    assert response.status_code == 400
    assert "non-public" in response.json()["detail"]


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "ftp:/example.com",
        "https:/example.com",
        "https://user:password@example.com",
        "https://example.com:8443",
        "http://999.999.999.999",
        "not a url",
    ],
)
def test_website_endpoint_rejects_invalid_urls(url):
    response = client.post("/api/v1/scans/website", json={"url": url})

    assert response.status_code == 400
    assert response.json()["detail"]


@pytest.mark.parametrize("request_method", ["HEAD", "GET"])
def test_website_endpoint_returns_live_check_shape(monkeypatch, request_method):
    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def request_public_target(target, addresses):
        return _complete_response(
            target,
            addresses,
            headers={
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "no-referrer",
                "permissions-policy": "camera=()",
                "server": "ExampleServer",
                "content-type": "text/html",
                "set-cookie": "session=must-not-be-persisted",
            },
            method=request_method,
        )

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_public_target
    )

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    result = response.json()["result"]
    assert response.json()["status"] == "completed"
    assert result["https_available"] is True
    assert result["ssl"]["valid"] is True
    assert result["ssl"]["expires"] == "2030-01-01T00:00:00+00:00"
    assert result["server"]["server"] == "ExampleServer"
    assert result["http_method"] == request_method
    assert result["security_response_headers_complete"] is True
    assert result["security_response_headers"] == {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    assert "set-cookie" not in result["security_response_headers"]
    assert result["security_headers"]["Strict-Transport-Security"]["value"] == (
        "max-age=31536000"
    )
    assert result["security_headers"]["X-Content-Type-Options"]["value"] == "nosniff"
    assert result["security_analysis"]["risk_score"] == 0
    assert result["risk_score"] == result["security_analysis"]["risk_score"]
    assert result["risk_level"] == result["security_analysis"]["risk_level"]
    assert result["security_analysis"]["findings"] == []


def test_website_checker_follows_public_https_redirect(monkeypatch):
    requested_urls = []

    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def request_public_target(target, addresses):
        requested_urls.append(target.url)
        if target.scheme == "http":
            return _complete_response(
                target,
                addresses,
                status_code=301,
                headers={"location": "https://example.com/secure"},
            )
        return _complete_response(
            target,
            addresses,
            headers={
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "no-referrer",
                "permissions-policy": "camera=()",
            },
        )

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_public_target
    )

    result = asyncio.run(analyze_website("http://example.com"))

    assert requested_urls == [
        "http://example.com/",
        "https://example.com/secure",
    ]
    assert result["https_redirect"]["enabled"] is True
    assert result["redirect_blocked"] is None


def test_website_endpoint_reports_missing_security_headers(monkeypatch):
    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def request_public_target(target, addresses):
        return _complete_response(target, addresses, headers={"server": "Test"})

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_public_target
    )

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )

    result = response.json()["result"]
    assert result["security_headers"]["Content-Security-Policy"]["present"] is False
    assert any(
        finding["issue"] == "Missing Content-Security-Policy"
        and finding["explanation"]
        and finding["header_name"] == "Content-Security-Policy"
        and finding["observed"]
        and finding["score_contribution"] == 8
        for finding in result["security_analysis"]["findings"]
    )
    assert result["security_analysis"]["risk_score"] > 0


def test_header_detection_is_case_insensitive_and_distinguishes_report_only_csp():
    response_headers = {
        "cOnTeNt-SeCuRiTy-PoLiCy-RePoRt-OnLy": "default-src 'self'",
        "X-FrAmE-OpTiOnS": "SAMEORIGIN",
    }

    results = _security_header_results(response_headers, True, True)

    assert results["X-Frame-Options"]["present"] is True
    assert results["X-Frame-Options"]["value"] == "SAMEORIGIN"
    assert results["Content-Security-Policy"]["present"] is False
    assert results["Content-Security-Policy"]["report_only"] is True
    assert results["Content-Security-Policy"]["report_only_value"] == "default-src 'self'"
    assert "not enforced" in results["Content-Security-Policy"]["explanation"]


def test_website_scan_reports_report_only_csp_as_unenforced(monkeypatch):
    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def request_public_target(target, addresses):
        return _complete_response(
            target,
            addresses,
            headers={
                "strict-transport-security": "max-age=31536000",
                "content-security-policy-report-only": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "SAMEORIGIN",
                "referrer-policy": "no-referrer",
                "permissions-policy": "camera=()",
            },
        )

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_public_target
    )

    result = asyncio.run(analyze_website("https://example.com"))

    findings = result["security_analysis"]["findings"]
    csp_finding = next(
        finding for finding in findings
        if finding["header_name"] == "Content-Security-Policy"
    )
    assert csp_finding["issue"] == "Content-Security-Policy is report-only"
    assert csp_finding["observed"] == (
        "Content-Security-Policy-Report-Only: default-src 'self' "
        "(report-only policies are not enforced)."
    )
    assert result["security_analysis"]["risk_score"] == 8


def test_website_endpoint_reports_certificate_expiring_soon(monkeypatch):
    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def request_public_target(target, addresses):
        response = _complete_response(
            target,
            addresses,
            headers={
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "no-referrer",
                "permissions-policy": "camera=()",
            },
        )
        response["ssl"]["days_remaining"] = 14
        return response

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_public_target
    )

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )

    result = response.json()["result"]
    assert result["security_analysis"]["risk_score"] == 10
    assert result["security_analysis"]["risk_level"] == "Low"
    assert result["security_analysis"]["findings"][0]["issue"] == (
        "TLS certificate expires soon"
    )


def test_website_endpoint_reports_invalid_tls_certificate(monkeypatch):
    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def invalid_certificate(target, addresses):
        raise ssl.SSLCertVerificationError(1, "certificate has expired")

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", invalid_certificate
    )

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )

    result = response.json()["result"]
    assert result["ssl"]["enabled"] is True
    assert result["ssl"]["valid"] is False
    assert "expired" in result["ssl"]["error"]
    assert result["security_analysis"]["risk_score"] == 30


def test_website_endpoint_rejects_untrusted_tls_certificate(monkeypatch):
    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def untrusted_certificate(target, addresses):
        raise ssl.SSLCertVerificationError(
            20, "unable to get local issuer certificate"
        )

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", untrusted_certificate
    )

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )

    result = response.json()["result"]
    assert result["ssl"]["enabled"] is True
    assert result["ssl"]["valid"] is False
    assert "issuer" in result["ssl"]["error"]
    assert result["security_analysis"]["risk_score"] == 30


def test_website_checker_follows_only_public_redirects(monkeypatch):
    requested_hosts = []
    original_resolve = website_scan._resolve_public_addresses

    async def resolve_target(target):
        if target.hostname == "example.com":
            return ["93.184.216.34"]
        return await original_resolve(target)

    async def request_target(target, addresses):
        requested_hosts.append(target.hostname)
        if target.scheme == "http":
            return _complete_response(
                target,
                addresses,
                status_code=302,
                headers={"location": "http://127.0.0.1/admin"},
            )
        return _complete_response(
            target,
            addresses,
            headers={
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "no-referrer",
                "permissions-policy": "camera=()",
            },
        )

    monkeypatch.setattr(website_scan, "_resolve_public_addresses", resolve_target)
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_target
    )

    result = asyncio.run(analyze_website("http://example.com"))

    assert result["redirect_blocked"] is not None
    assert "non-public" in result["redirect_blocked"]["reason"]
    assert "127.0.0.1" not in requested_hosts
    assert result["security_analysis"]["risk_level"] == "High"


def test_website_checker_blocks_https_downgrade_redirect(monkeypatch):
    requested_urls = []

    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def request_public_target(target, addresses):
        requested_urls.append(target.url)
        return _complete_response(
            target,
            addresses,
            status_code=302,
            headers={"location": "http://example.com/login"},
        )

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", request_public_target
    )

    result = asyncio.run(analyze_website("https://example.com"))

    assert result["redirect_blocked"]["reason"] == (
        "HTTPS-to-HTTP downgrade redirects are blocked."
    )
    assert requested_urls == ["https://example.com/"]


def test_website_endpoint_enforces_overall_timeout(monkeypatch):
    async def slow_analysis(url):
        await asyncio.sleep(0.1)

    monkeypatch.setattr(scanners, "analyze_website", slow_analysis)
    monkeypatch.setattr(scanners, "TOTAL_TIMEOUT_SECONDS", 0.001)

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 504


def test_website_response_headers_have_a_size_limit():
    class OversizedHeaderReader:
        def __init__(self):
            self.lines = [
                b"HTTP/1.1 200 OK\r\n",
                b"X-Test: " + b"a" * MAX_RESPONSE_HEADER_BYTES + b"\r\n",
            ]

        async def readline(self):
            return self.lines.pop(0)

    with pytest.raises(WebsiteScanError, match="size limit"):
        asyncio.run(_read_response_headers(OversizedHeaderReader()))


def test_http_request_reads_headers_without_resolving_again():
    async def exercise_request():
        async def handler(reader, writer):
            await reader.readline()
            while await reader.readline() != b"\r\n":
                pass
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: LocalTest\r\n"
                b"Content-Security-Policy: default-src 'self'\r\n"
                b"Content-Security-Policy-Report-Only: default-src 'none'\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: 999999999\r\n"
                b"Connection: close\r\n\r\n"
            )
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        target = WebsiteTarget(
            url="http://example.com/",
            scheme="http",
            hostname="example.com",
            port=port,
            request_target="/",
            host_header="example.com",
        )
        try:
            result = await _request_once(target, ["127.0.0.1"])
        finally:
            server.close()
            await server.wait_closed()
        return result

    result = asyncio.run(exercise_request())

    assert result["status_code"] == 200
    assert result["method"] == "HEAD"
    assert result["headers"]["server"] == "LocalTest"
    assert result["headers"]["content-security-policy"] == "default-src 'self'"
    assert result["headers"]["x-content-type-options"] == "nosniff"
    assert result["headers"]["content-length"] == "999999999"
    evaluated = _security_header_results(result["headers"], True, False)
    assert evaluated["Content-Security-Policy"]["present"] is True
    assert evaluated["X-Content-Type-Options"]["present"] is True
    assert evaluated["Content-Security-Policy"]["report_only"] is True
    assert evaluated["Strict-Transport-Security"]["applicable"] is False


def test_dns_resolution_timeout_has_structured_error(monkeypatch):
    async def timeout_resolution(*args, **kwargs):
        coroutine = args[0]
        coroutine.close()
        raise asyncio.TimeoutError()

    monkeypatch.setattr(website_scan.asyncio, "wait_for", timeout_resolution)
    target = parse_website_url("https://slow-dns.example")

    with pytest.raises(DNSResolutionTimeout) as exc:
        asyncio.run(website_scan._resolve_public_addresses(target))
    assert exc.value.error_code == "dns_timeout"


def test_connection_timeout_uses_separate_short_deadline(monkeypatch):
    async def open_connection(*args, **kwargs):
        await asyncio.sleep(0.02)
        raise asyncio.TimeoutError()

    monkeypatch.setattr(website_scan.asyncio, "open_connection", open_connection)
    target = parse_website_url("http://unreachable.example")

    with pytest.raises(ConnectionTimeout) as exc:
        asyncio.run(_request_once(target, ["192.0.2.10"]))
    assert exc.value.error_code == "connection_timeout"
    assert CONNECTION_TIMEOUT_SECONDS < READ_TIMEOUT_SECONDS


def test_slow_http_server_times_out_after_read_deadline(monkeypatch):
    async def slow_handler(reader, writer):
        await asyncio.sleep(READ_TIMEOUT_SECONDS + 0.1)
        writer.close()

    async def exercise_request():
        server = await asyncio.start_server(slow_handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        target = WebsiteTarget(
            url="http://example.com/",
            scheme="http",
            hostname="example.com",
            port=port,
            request_target="/",
            host_header="example.com",
        )
        try:
            await _request_once(target, ["127.0.0.1"])
        finally:
            server.close()
            await server.wait_closed()

    with pytest.raises(HTTPTimeout) as exc:
        asyncio.run(exercise_request())
    assert exc.value.error_code == "http_timeout"


def test_redirect_limit_is_reported_and_not_followed(monkeypatch):
    requested_urls = []

    async def resolve_public_target(target):
        return ["93.184.216.34"]

    async def redirect_forever(target, addresses):
        requested_urls.append(target.url)
        sequence = len(requested_urls)
        return _complete_response(
            target,
            addresses,
            status_code=302,
            headers={"location": f"https://example.com/next-{sequence}"},
        )

    monkeypatch.setattr(
        website_scan, "_resolve_public_addresses", resolve_public_target
    )
    monkeypatch.setattr(
        website_scan, "_request_with_head_fallback", redirect_forever
    )

    result = asyncio.run(analyze_website("https://example.com"))

    assert len(requested_urls) <= 6
    assert result["redirect_blocked"] is not None
    assert "Redirect limit" in result["redirect_blocked"]["reason"]


def test_dns_failure_has_structured_error(monkeypatch):
    async def dns_failure(target):
        raise website_scan.DNSResolutionError(
            "DNS resolution failed. The website hostname could not be resolved.",
            "dns_error",
        )

    monkeypatch.setattr(website_scan, "_resolve_public_addresses", dns_failure)

    response = client.post(
        "/api/v1/scans/website",
        json={"url": "https://missing.example"},
    )

    assert response.status_code == 502
    assert response.json()["detail"]["code"] == "dns_error"


def test_head_timeout_falls_back_to_get(monkeypatch):
    methods = []
    target = parse_website_url("http://example.com")

    async def request_once(request_target, addresses, method="HEAD"):
        methods.append(method)
        if method == "HEAD":
            raise HTTPTimeout(
                "The HTTP server did not return response headers before the read deadline.",
                "http_timeout",
            )
        return _complete_response(
            request_target,
            addresses,
            status_code=200,
            method=method,
        )

    monkeypatch.setattr(website_scan, "_request_once", request_once)

    result = asyncio.run(
        website_scan._request_with_head_fallback(target, ["192.0.2.10"])
    )

    assert methods == ["HEAD", "GET"]
    assert result["status_code"] == 200
    assert result["method"] == "GET"
