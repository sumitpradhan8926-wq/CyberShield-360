from types import SimpleNamespace

import dns.exception
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import scanners
from app.security import ip_dns_scan
from app.security.auth import get_current_user


@pytest.fixture
def client(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=8127)
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)


@pytest.fixture
def patch_resolver(monkeypatch):
    def install(responses=None, errors=None):
        class FakeResolver:
            timeout = None
            lifetime = None

            def __init__(self, configure=True):
                self.calls = []

            def resolve(self, name, record_type, lifetime, search):
                self.calls.append((name, record_type, lifetime, search))
                error = (errors or {}).get(record_type)
                if error is not None:
                    raise error
                return (responses or {}).get(record_type, [])

        resolver = FakeResolver()
        monkeypatch.setattr(
            ip_dns_scan.dns.resolver,
            "Resolver",
            lambda configure=True: resolver,
        )
        return resolver

    return install


def test_valid_domain_returns_dns_records_and_ip_classification(client, patch_resolver):
    patch_resolver(
        {
            "A": ["93.184.216.34"],
            "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
            "CNAME": ["canonical.example.com."],
            "MX": ["10 mail.example.com."],
            "NS": ["ns1.example.com."],
            "TXT": ['"v=spf1 -all"'],
            "SOA": ["ns1.example.com. hostmaster.example.com. 1 3600 600 604800 300"],
            "CAA": ['0 issue "ca.example"'],
            "SRV": ["10 20 443 service.example.com."],
            "PTR": ["ptr.example.com."],
        }
    )

    response = client.post("/api/v1/scans/ip-dns", json={"domain": "Example.COM."})

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["query"] == "example.com"
    assert result["query_type"] == "domain"
    assert result["lookup_status"] == "completed"
    assert {item["address"] for item in result["ip_addresses"]} == {
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    }
    assert all(item["classification"] == "Public" for item in result["ip_addresses"])
    assert result["dns_records"]["MX"]["records"] == ["10 mail.example.com."]
    assert result["dns_records"]["NS"]["records"] == ["ns1.example.com."]
    assert result["dns_records"]["CNAME"]["records"] == ["canonical.example.com."]
    assert result["dns_records"]["TXT"]["records"] == ['"v=spf1 -all"']
    assert result["dns_records"]["SOA"]["status"] == "available"
    assert result["dns_records"]["CAA"]["status"] == "available"
    assert result["dns_records"]["SRV"]["status"] == "available"
    assert result["dns_records"]["PTR"]["status"] == "available"


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com/path",
        "bad domain.example",
        "example..com",
        "999.999.999.999",
        "localhost",
    ],
)
def test_invalid_domain_or_url_is_rejected(client, target):
    response = client.post("/api/v1/scans/ip-dns", json={"domain": target})

    assert response.status_code == 422


def test_valid_ipv4_input_is_classified_and_uses_ptr_only(patch_resolver):
    resolver = patch_resolver({"PTR": ["host.example.net."]})

    result = ip_dns_scan.analyze_ip_dns("93.184.216.34")

    assert result["query_type"] == "ip"
    assert result["ip_addresses"][0]["address"] == "93.184.216.34"
    assert result["ip_addresses"][0]["classification"] == "Public"
    assert result["ip_addresses"][0]["ptr"]["records"] == ["host.example.net."]
    assert all(call[1] == "PTR" for call in resolver.calls)


def test_valid_ipv6_input_is_supported(patch_resolver):
    patch_resolver({"PTR": ["v6.example.net."]})

    result = ip_dns_scan.analyze_ip_dns("[2606:4700:4700::1111]")

    assert result["query_type"] == "ip"
    assert result["ip_addresses"][0]["version"] == 6
    assert result["ip_addresses"][0]["classification"] == "Public"
    assert result["ip_addresses"][0]["ptr"]["records"] == ["v6.example.net."]


@pytest.mark.parametrize(
    ("address", "classification"),
    [
        ("10.0.0.8", "Private"),
        ("127.0.0.1", "Loopback"),
        ("192.0.2.10", "Reserved"),
    ],
)
def test_non_public_ip_classification_does_not_query_ptr(
    patch_resolver,
    address,
    classification,
):
    resolver = patch_resolver()

    result = ip_dns_scan.analyze_ip_dns(address)

    assert result["ip_addresses"][0]["classification"] == classification
    assert result["ip_addresses"][0]["ptr"]["status"] == "not_applicable"
    assert resolver.calls == []


def test_dns_timeout_is_reported_as_unavailable(client, patch_resolver):
    patch_resolver(errors={"A": dns.exception.Timeout("test timeout")})

    response = client.post("/api/v1/scans/ip-dns", json={"domain": "example.com"})

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["lookup_status"] == "partial"
    assert result["dns_records"]["A"]["status"] == "unavailable"
    assert result["dns_records"]["A"]["error"] == "The DNS query timed out."


def test_total_deadline_prevents_additional_dns_queries(monkeypatch, patch_resolver):
    resolver = patch_resolver()
    monkeypatch.setattr(ip_dns_scan, "DNS_TOTAL_TIMEOUT_SECONDS", 1.0)
    clock_values = iter((0.0,))
    monkeypatch.setattr(
        ip_dns_scan,
        "time",
        SimpleNamespace(monotonic=lambda: next(clock_values, 2.0)),
    )

    result = ip_dns_scan.analyze_ip_dns("example.com")

    assert result["lookup_status"] == "failed"
    assert result["dns_records"]["A"]["status"] == "unavailable"
    assert "deadline" in result["dns_records"]["A"]["error"]
    assert resolver.calls == []


def test_dns_failure_is_reported_without_claiming_empty_records(client, patch_resolver):
    patch_resolver(errors={"A": dns.exception.DNSException("test failure")})

    response = client.post("/api/v1/scans/ip-dns", json={"domain": "example.com"})

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["lookup_status"] == "partial"
    assert result["dns_records"]["A"]["status"] == "unavailable"
    assert result["dns_records"]["A"]["error"] == "The DNS query failed."


def test_empty_answer_is_distinct_from_unavailable(client, patch_resolver):
    patch_resolver()

    response = client.post("/api/v1/scans/ip-dns", json={"domain": "example.com"})

    assert response.status_code == 200
    assert response.json()["result"]["dns_records"]["A"]["status"] == "empty"


def test_dns_record_results_are_capped(patch_resolver, monkeypatch):
    monkeypatch.setattr(ip_dns_scan, "MAX_RECORDS_PER_TYPE", 4)
    resolver = patch_resolver({"A": [f"8.8.8.{address}" for address in range(1, 10)]})

    result = ip_dns_scan.analyze_ip_dns("example.com")

    assert len(result["dns_records"]["A"]["records"]) == 4
    assert len(result["ip_addresses"]) == 4
    assert all(call[1] in ip_dns_scan.DNS_RECORD_TYPES or call[1] == "PTR" for call in resolver.calls)


def test_ip_dns_endpoint_requires_authentication():
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as test_client:
            response = test_client.post(
                "/api/v1/scans/ip-dns",
                json={"domain": "example.com"},
            )
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)

    assert response.status_code == 401


def test_ip_dns_endpoint_rate_limits_each_authenticated_user(client, monkeypatch, patch_resolver):
    patch_resolver()
    ip_dns_scan._user_requests.clear()
    monkeypatch.setattr(ip_dns_scan, "IP_DNS_RATE_LIMIT", 1)

    first = client.post("/api/v1/scans/ip-dns", json={"domain": "example.com"})
    second = client.post("/api/v1/scans/ip-dns", json={"domain": "example.com"})

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
