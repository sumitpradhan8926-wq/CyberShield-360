import errno
import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import dns.exception
import dns.resolver
import jwt
import pytest
from fastapi.testclient import TestClient

from app.config import Settings, settings
from app.db.session import get_db
from app.main import app as app_main
from app.routers import scanners
from app.security import port_scan
from app.security.auth import get_current_user
from main import app as legacy_app

PUBLIC_IP = "8.8.8.8"
AUTHORIZED_HOST = "scanner.example.test"


def public_dns_records(address: str = PUBLIC_IP):
    return [ipaddress.ip_address(address)]


class FakeSocket:
    def __init__(self, result=errno.ECONNREFUSED):
        self.result = result
        self.family = None
        self.timeout = None
        self.blocking = True
        self.destination = None
        self.closed = False
        self.socket_error = None
        self.getsockopt_calls = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True

    def settimeout(self, timeout):
        self.timeout = timeout

    def setblocking(self, blocking):
        self.blocking = blocking

    def connect_ex(self, destination):
        self.destination = destination
        if self.result == "timeout":
            raise socket.timeout()
        return self.result

    def getsockopt(self, level, option):
        self.getsockopt_calls += 1
        return self.socket_error if self.socket_error is not None else self.result


@pytest.fixture(autouse=True)
def reset_port_scan_state(monkeypatch):
    port_scan._user_requests.clear()
    monkeypatch.setattr(
        port_scan,
        "_scan_slots",
        threading.BoundedSemaphore(port_scan.PORT_SCAN_MAX_CONCURRENCY),
    )
    yield
    port_scan._user_requests.clear()


@pytest.fixture
def authorized_settings(monkeypatch):
    monkeypatch.setattr(
        port_scan.settings,
        "allowed_scan_hosts",
        [AUTHORIZED_HOST],
    )


@pytest.fixture
def authenticated_client(monkeypatch):
    previous_overrides = app_main.dependency_overrides.copy()
    app_main.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=82001)
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    try:
        with TestClient(app_main) as client:
            yield client
    finally:
        app_main.dependency_overrides.clear()
        app_main.dependency_overrides.update(previous_overrides)


def install_dns(monkeypatch, records=None):
    calls = []

    def fake_resolve(host, deadline):
        calls.append(host)
        return public_dns_records() if records is None else records

    monkeypatch.setattr(port_scan, "_resolve_dns_addresses", fake_resolve)
    return calls


def install_sockets(monkeypatch, result=errno.ECONNREFUSED):
    sockets = []

    def fake_socket(family, socket_type):
        instance = FakeSocket(result)
        instance.family = family
        sockets.append(instance)
        return instance

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)
    return sockets


def test_local_test_mode_settings_load_from_environment(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEBUG", "true")
    monkeypatch.setenv("PORT_SCANNER_LOCAL_TEST_MODE", "true")

    loaded = Settings.from_env()

    assert loaded.env == "development"
    assert loaded.debug is True
    assert loaded.port_scanner_local_test_mode is True


def test_missing_and_invalid_jwt_are_rejected(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "jwt_secret_key", "test-secret-" * 4)
    monkeypatch.setattr(port_scan.settings, "jwt_algorithm", "HS256")
    for application in (app_main, legacy_app):
        with TestClient(application) as client:
            missing = client.post(
                "/api/v1/scans/port",
                json={"target": AUTHORIZED_HOST, "ports": [80]},
            )
            invalid = client.post(
                "/api/v1/scans/port",
                headers={"Authorization": "Bearer not-a-valid-token"},
                json={"target": AUTHORIZED_HOST, "ports": [80]},
            )
        assert missing.status_code == 401
        assert invalid.status_code == 401


@pytest.mark.parametrize("application", [app_main, legacy_app])
def test_valid_jwt_is_accepted_by_both_entrypoints(application, monkeypatch):
    user_id = 82005 if application is app_main else 82006
    secret = "port-scan-test-secret-that-is-long-enough"
    monkeypatch.setattr(settings, "jwt_secret_key", secret)
    monkeypatch.setattr(settings, "jwt_algorithm", "HS256")
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": str(user_id),
            "role": "user",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "type": "access",
        },
        secret,
        algorithm="HS256",
    )
    user = SimpleNamespace(id=user_id, is_active=True, role="user")

    class FakeSession:
        def get(self, model, requested_id):
            return user if requested_id == user_id else None

    def override_get_db():
        yield FakeSession()

    previous_overrides = application.dependency_overrides.copy()
    application.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    monkeypatch.setattr(
        scanners,
        "scan_ports",
        lambda target, ports, timeout: {
            "target": target,
            "requested_ports": ports,
            "open_ports": [],
            "closed_ports": [],
            "blocked_ports": [],
            "unknown_ports": ports,
            "results": [{"port": port, "status": "unknown"} for port in ports],
        },
    )
    try:
        with TestClient(application) as client:
            response = client.post(
                "/api/v1/scans/port",
                headers={"Authorization": f"Bearer {token}"},
                json={"target": AUTHORIZED_HOST, "ports": [443]},
            )
    finally:
        application.dependency_overrides.clear()
        application.dependency_overrides.update(previous_overrides)

    assert response.status_code == 200
    assert response.json()["unknown_ports"] == [443]


def test_authorized_target_scans_using_numeric_pinned_address(
    monkeypatch,
    authorized_settings,
):
    dns_calls = install_dns(monkeypatch)
    sockets = install_sockets(monkeypatch, result=0)

    result = port_scan.scan_ports(AUTHORIZED_HOST, [80, 443], timeout=0.5)

    assert dns_calls == [AUTHORIZED_HOST]
    assert result["target"] == AUTHORIZED_HOST
    assert result["open_ports"] == [80, 443]
    assert [sock.destination for sock in sockets] == [(PUBLIC_IP, 80), (PUBLIC_IP, 443)]
    assert all(sock.closed for sock in sockets)


def test_unauthorized_target_is_rejected_without_dns(monkeypatch, authorized_settings):
    dns_calls = install_dns(monkeypatch)

    with pytest.raises(port_scan.UnauthorizedPortScanTarget):
        port_scan.scan_ports("other.example.test", [80])

    assert dns_calls == []


@pytest.mark.parametrize(
    "target",
    [
        "https://scanner.example.test",
        "scanner.example.test:443",
        "127.1",
        "2130706433",
        "0177.0.0.1",
        "192.168.001.001",
        "[2001:4860:4860::8888]",
        "fe80::1%12",
        "192.0.2.1/24",
    ],
)
def test_malformed_or_ambiguous_target_formats_are_rejected(target):
    with pytest.raises(port_scan.InvalidPortScanTarget):
        port_scan.normalize_target(target)


@pytest.mark.parametrize(
    ("target", "expected_family", "expected_destination"),
    [
        ("8.8.8.8", socket.AF_INET, ("8.8.8.8", 443)),
        (
            "2606:4700:4700::1111",
            socket.AF_INET6,
            ("2606:4700:4700::1111", 443, 0, 0),
        ),
    ],
)
def test_allowlisted_public_ip_literals_are_scanned_directly(
    monkeypatch,
    target,
    expected_family,
    expected_destination,
):
    monkeypatch.setattr(port_scan.settings, "allowed_scan_hosts", [target])
    sockets = install_sockets(monkeypatch, result=0)

    result = port_scan.scan_ports(target, [443])

    assert result["open_ports"] == [443]
    assert len(sockets) == 1
    assert sockets[0].family == expected_family
    assert sockets[0].destination == expected_destination


@pytest.mark.parametrize(
    "target",
    [
        "localhost",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
        "192.0.2.1",
        "198.51.100.10",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "fd00:ec2::254",
    ],
)
def test_local_private_reserved_multicast_and_metadata_targets_are_rejected(
    target,
    monkeypatch,
):
    monkeypatch.setattr(port_scan.settings, "allowed_scan_hosts", [target])
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", False)
    monkeypatch.setattr(port_scan.settings, "debug", False)
    monkeypatch.setattr(port_scan.settings, "env", "development")

    with pytest.raises(port_scan.UnsafePortScanTarget):
        port_scan.scan_ports(target, [80])


def test_local_test_mode_requires_debug(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", False)
    monkeypatch.setattr(port_scan.settings, "env", "development")

    with pytest.raises(
        (port_scan.UnauthorizedPortScanTarget, port_scan.UnsafePortScanTarget)
    ):
        port_scan.scan_ports("127.0.0.1", [80])


def test_local_test_mode_is_disabled_by_default(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", False)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")

    with pytest.raises(
        (port_scan.UnauthorizedPortScanTarget, port_scan.UnsafePortScanTarget)
    ):
        port_scan.scan_ports("127.0.0.1", [80])


@pytest.mark.parametrize("environment", ["production", "prod"])
def test_local_test_mode_never_activates_in_production(monkeypatch, environment):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", environment)

    with pytest.raises(
        (port_scan.UnauthorizedPortScanTarget, port_scan.UnsafePortScanTarget)
    ):
        port_scan.scan_ports("127.0.0.1", [80])


@pytest.mark.parametrize(
    ("target", "expected_family", "expected_destination"),
    [
        ("127.0.0.1", socket.AF_INET, ("127.0.0.1", 80)),
        ("::1", socket.AF_INET6, ("::1", 80, 0, 0)),
    ],
)
def test_local_test_mode_allows_only_loopback_literals_with_mocked_sockets(
    monkeypatch,
    target,
    expected_family,
    expected_destination,
):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    sockets = install_sockets(monkeypatch, result=0)

    result = port_scan.scan_ports(target, [80])

    assert result["open_ports"] == [80]
    assert len(sockets) == 1
    assert sockets[0].family == expected_family
    assert sockets[0].destination == expected_destination


@pytest.mark.parametrize(
    "target",
    [
        "localhost",
        "127.0.0.2",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "::ffff:127.0.0.1",
        "fd00::1",
        "fd00:ec2::254",
    ],
)
def test_local_test_mode_rejects_all_non_exact_loopback_targets(monkeypatch, target):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    sockets = install_sockets(monkeypatch)

    with pytest.raises((port_scan.UnauthorizedPortScanTarget, port_scan.UnsafePortScanTarget)):
        port_scan.scan_ports(target, [80])

    assert sockets == []


def test_all_dns_answers_must_be_public(monkeypatch, authorized_settings):
    install_dns(
        monkeypatch,
        records=public_dns_records()
        + [ipaddress.ip_address("10.0.0.9")],
    )
    sockets = install_sockets(monkeypatch)

    with pytest.raises(port_scan.UnsafePortScanTarget):
        port_scan.scan_ports(AUTHORIZED_HOST, [80])

    assert sockets == []


def test_dns_rebinding_cannot_change_pinned_connection_target(
    monkeypatch,
    authorized_settings,
):
    calls = []

    def rebinding_getaddrinfo(host, *args, **kwargs):
        calls.append(host)
        address = PUBLIC_IP if len(calls) == 1 else "127.0.0.1"
        return public_dns_records(address)

    monkeypatch.setattr(port_scan, "_resolve_dns_addresses", rebinding_getaddrinfo)
    sockets = install_sockets(monkeypatch, result=0)

    port_scan.scan_ports(AUTHORIZED_HOST, [443])

    assert calls == [AUTHORIZED_HOST]
    assert sockets[0].destination == (PUBLIC_IP, 443)


def test_dns_resolution_failure_is_reported(monkeypatch, authorized_settings):
    def fail_resolution(*args, **kwargs):
        raise port_scan.PortScanResolutionError("synthetic resolver failure")

    monkeypatch.setattr(port_scan, "_resolve_dns_addresses", fail_resolution)

    with pytest.raises(port_scan.PortScanResolutionError):
        port_scan.scan_ports(AUTHORIZED_HOST, [80])


def test_dns_queries_are_bounded_and_collect_ipv4_and_ipv6(monkeypatch):
    calls = []

    class FakeRecord:
        def __init__(self, value):
            self.value = value

        def __str__(self):
            return self.value

    class FakeAnswer:
        def __init__(self, records):
            self.rrset = records

    class FakeResolver:
        def __init__(self, configure):
            assert configure is True
            self.timeout = None
            self.lifetime = None

        def resolve(self, target, record_type, lifetime, search):
            calls.append((target, record_type, lifetime, search))
            if record_type == "A":
                return FakeAnswer([FakeRecord(PUBLIC_IP)])
            return FakeAnswer([FakeRecord("2606:4700:4700::1111")])

    monkeypatch.setattr(port_scan.dns.resolver, "Resolver", FakeResolver)

    addresses = port_scan._resolve_dns_addresses(
        AUTHORIZED_HOST,
        time.monotonic() + 2,
    )

    assert addresses == [
        ipaddress.ip_address(PUBLIC_IP),
        ipaddress.ip_address("2606:4700:4700::1111"),
    ]
    assert [call[1] for call in calls] == ["A", "AAAA"]
    assert all(0 < call[2] <= port_scan.PORT_SCAN_DNS_QUERY_TIMEOUT_SECONDS for call in calls)
    assert all(call[3] is False for call in calls)


def test_dns_query_timeout_fails_closed(monkeypatch):
    class FakeResolver:
        def __init__(self, configure):
            pass

        def resolve(self, *args, **kwargs):
            raise dns.exception.Timeout("synthetic DNS timeout")

    monkeypatch.setattr(port_scan.dns.resolver, "Resolver", FakeResolver)

    with pytest.raises(port_scan.PortScanResolutionError, match="timed out"):
        port_scan._resolve_dns_addresses(
            AUTHORIZED_HOST,
            time.monotonic() + 2,
        )


def test_actual_dns_adapter_rejects_private_answer(
    monkeypatch,
    authorized_settings,
):
    class FakeRecord:
        def __str__(self):
            return "10.0.0.9"

    class FakeAnswer:
        rrset = [FakeRecord()]

    class FakeResolver:
        def __init__(self, configure):
            pass

        def resolve(self, target, record_type, lifetime, search):
            if record_type == "A":
                return FakeAnswer()
            return type("EmptyAnswer", (), {"rrset": []})()

    monkeypatch.setattr(port_scan.dns.resolver, "Resolver", FakeResolver)

    with pytest.raises(port_scan.UnsafePortScanTarget):
        port_scan.scan_ports(AUTHORIZED_HOST, [80])


@pytest.mark.parametrize(
    "ports",
    [
        [],
        [0],
        [65536],
        [80, 65536],
        [True],
        [80, 80],
        list(range(1, port_scan.PORT_SCAN_MAX_PORTS + 2)),
    ],
)
def test_service_rejects_invalid_ports(monkeypatch, authorized_settings, ports):
    with pytest.raises(port_scan.InvalidPortList):
        port_scan.scan_ports(AUTHORIZED_HOST, ports)


@pytest.mark.parametrize(
    "payload",
    [
        {"target": AUTHORIZED_HOST, "ports": [0]},
        {"target": AUTHORIZED_HOST, "ports": [65536]},
        {"target": AUTHORIZED_HOST, "ports": ["80"]},
        {"target": "999.1.1.1", "ports": [80]},
        {"target": "127.0.0.1:8000", "ports": [80]},
        {"target": AUTHORIZED_HOST, "ports": [80, 80]},
        {
            "target": AUTHORIZED_HOST,
            "ports": list(range(1, port_scan.PORT_SCAN_MAX_PORTS + 2)),
        },
        {"target": "https://scanner.example.test/path", "ports": [80]},
        {"target": AUTHORIZED_HOST, "ports": [80], "unexpected": True},
    ],
)
def test_api_rejects_invalid_port_requests(authenticated_client, payload):
    response = authenticated_client.post("/api/v1/scans/port", json=payload)

    assert response.status_code == 422


def test_per_port_timeout_is_applied_and_socket_closes(
    monkeypatch,
    authorized_settings,
):
    install_dns(monkeypatch)
    sockets = install_sockets(monkeypatch, result="timeout")

    result = port_scan.scan_ports(AUTHORIZED_HOST, [80], timeout=0.25)

    assert result["unknown_ports"] == [80]
    assert sockets[0].blocking is False
    assert sockets[0].closed


def test_mocked_connection_refused_is_closed(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    sockets = install_sockets(monkeypatch, result=errno.ECONNREFUSED)

    result = port_scan.scan_ports("127.0.0.1", [80])

    assert result["closed_ports"] == [80]
    assert result["open_ports"] == []
    assert len(sockets) == 1


@pytest.mark.parametrize(
    "refused_code",
    [errno.ECONNREFUSED, getattr(socket, "WSAECONNREFUSED", 10061)],
)
def test_raised_connection_refused_is_closed(monkeypatch, refused_code, caplog):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    caplog.set_level("WARNING", logger="cybershield.port_scan")
    sockets = []

    class RefusedSocket(FakeSocket):
        def connect_ex(self, destination):
            self.destination = destination
            raise OSError(refused_code, "Connection refused")

    def fake_socket(family, socket_type):
        instance = RefusedSocket()
        instance.family = family
        sockets.append(instance)
        return instance

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)

    result = port_scan.scan_ports("127.0.0.1", [18080])

    assert result["closed_ports"] == [18080]
    assert result["open_ports"] == []
    assert result["unknown_ports"] == []
    assert sockets[0].closed
    assert "error_type=ConnectionRefusedError" in caplog.text
    assert f"errno={refused_code}" in caplog.text
    assert "winerror=" in caplog.text
    assert "classification=closed" in caplog.text


def test_raised_refusal_after_pending_connect_is_closed(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    pending = getattr(socket, "WSAEWOULDBLOCK", 10035)
    sockets = []

    class RefusedSocket(FakeSocket):
        def getsockopt(self, level, option):
            self.getsockopt_calls += 1
            raise OSError(errno.ECONNREFUSED, "Connection refused")

    def fake_socket(family, socket_type):
        instance = RefusedSocket(pending)
        instance.family = family
        sockets.append(instance)
        return instance

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)
    monkeypatch.setattr(
        port_scan.select,
        "select",
        lambda readers, writers, errors, timeout: ([], writers, []),
    )

    result = port_scan.scan_ports("127.0.0.1", [18080])

    assert result["closed_ports"] == [18080]
    assert result["unknown_ports"] == []
    assert sockets[0].getsockopt_calls == 1
    assert sockets[0].closed


def test_authenticated_api_reports_closed_for_refused_loopback_port(
    authenticated_client,
    monkeypatch,
    caplog,
):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    caplog.set_level("WARNING", logger="cybershield.port_scan")
    closed_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_socket.bind(("127.0.0.1", 0))
    port = closed_socket.getsockname()[1]
    closed_socket.close()

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": "127.0.0.1", "ports": [port], "timeout": 2.5},
    )

    assert response.status_code == 200
    assert response.json()["closed_ports"] == [port]
    assert response.json()["results"] == [{"port": port, "status": "closed"}]
    assert f"port={port}" in caplog.text
    assert "classification=closed" in caplog.text
    assert "errno=" in caplog.text
    assert "winerror=" in caplog.text


def test_mocked_connection_timeout_is_unknown(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    sockets = install_sockets(monkeypatch, result="timeout")

    result = port_scan.scan_ports("127.0.0.1", [80], timeout=0.25)

    assert result["unknown_ports"] == [80]
    assert sockets[0].closed


def test_mocked_network_unreachable_is_unknown(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    unreachable = getattr(errno, "ENETUNREACH", None)
    if unreachable is None:
        unreachable = 10051
    sockets = install_sockets(monkeypatch, result=unreachable)

    result = port_scan.scan_ports("127.0.0.1", [80])

    assert result["unknown_ports"] == [80]
    assert result["blocked_ports"] == []


@pytest.mark.parametrize("final_error", [0, errno.ECONNREFUSED])
def test_pending_connect_waits_for_socket_error(monkeypatch, final_error):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    pending = getattr(errno, "EINPROGRESS", getattr(errno, "EWOULDBLOCK", 10035))
    sockets = []

    def fake_socket(family, socket_type):
        instance = FakeSocket(pending)
        instance.socket_error = final_error
        sockets.append(instance)
        return instance

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)
    monkeypatch.setattr(
        port_scan.select,
        "select",
        lambda readers, writers, errors, timeout: ([], writers, []),
    )

    result = port_scan.scan_ports("127.0.0.1", [80])

    assert len(sockets) == 1
    if final_error == 0:
        assert result["open_ports"] == [80]
    else:
        assert result["closed_ports"] == [80]


def test_pending_select_timeout_is_unknown_and_socket_closes(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    pending = getattr(errno, "EINPROGRESS", getattr(errno, "EWOULDBLOCK", 10035))
    sockets = []

    def fake_socket(family, socket_type):
        instance = FakeSocket(pending)
        sockets.append(instance)
        return instance

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)
    monkeypatch.setattr(
        port_scan.select,
        "select",
        lambda readers, writers, errors, timeout: ([], [], []),
    )

    result = port_scan.scan_ports("127.0.0.1", [80], timeout=0.25)

    assert result["unknown_ports"] == [80]
    assert len(sockets) == 1
    assert sockets[0].closed


def test_windows_wsaewouldblock_checks_so_error_after_select(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    wsa_would_block = getattr(socket, "WSAEWOULDBLOCK", 10035)
    monkeypatch.setattr(
        port_scan,
        "_PENDING_CONNECT_ERRNOS",
        port_scan._PENDING_CONNECT_ERRNOS | {wsa_would_block},
    )
    sockets = []

    def fake_socket(family, socket_type):
        instance = FakeSocket(wsa_would_block)
        instance.family = family
        instance.socket_error = errno.ECONNREFUSED
        sockets.append(instance)
        return instance

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)
    monkeypatch.setattr(
        port_scan.select,
        "select",
        lambda readers, writers, errors, timeout: ([], writers, []),
    )

    result = port_scan.scan_ports("127.0.0.1", [22], timeout=0.25)

    assert result["closed_ports"] == [22]
    assert sockets[0].blocking is False
    assert sockets[0].getsockopt_calls == 1
    assert sockets[0].closed


def test_windows_wsaewouldblock_wait_uses_only_remaining_port_deadline(monkeypatch):
    class FakeClock:
        now = 100.0

        def monotonic(self):
            return self.now

        def advance(self, seconds):
            self.now += seconds

    clock = FakeClock()
    monkeypatch.setattr(port_scan.time, "monotonic", clock.monotonic)
    wsa_would_block = getattr(socket, "WSAEWOULDBLOCK", 10035)
    monkeypatch.setattr(
        port_scan,
        "_PENDING_CONNECT_ERRNOS",
        port_scan._PENDING_CONNECT_ERRNOS | {wsa_would_block},
    )
    wait_timeouts = []
    sockets = []

    class DelayedPendingSocket(FakeSocket):
        def connect_ex(self, destination):
            self.destination = destination
            clock.advance(0.06)
            return wsa_would_block

    def fake_socket(family, socket_type):
        instance = DelayedPendingSocket(wsa_would_block)
        instance.family = family
        sockets.append(instance)
        return instance

    def fake_select(readers, writers, errors, timeout):
        wait_timeouts.append(timeout)
        clock.advance(timeout)
        return [], [], []

    monkeypatch.setattr(port_scan.socket, "socket", fake_socket)
    monkeypatch.setattr(port_scan.select, "select", fake_select)
    start = clock.monotonic()

    state = port_scan._connect_to_port(
        [ipaddress.ip_address("127.0.0.1")],
        22,
        timeout=0.1,
        deadline=start + 1.0,
    )

    elapsed = clock.monotonic() - start
    assert state == "unknown"
    assert wait_timeouts == pytest.approx([0.04])
    assert elapsed <= 0.1
    assert sockets[0].blocking is False
    assert sockets[0].closed


def test_socket_diagnostics_log_type_and_codes_without_target(
    monkeypatch,
    authorized_settings,
    caplog,
):
    install_dns(monkeypatch)

    class ErrorSocket(FakeSocket):
        def connect_ex(self, destination):
            raise OSError(10051, "sensitive.example.test")

    monkeypatch.setattr(
        port_scan.socket,
        "socket",
        lambda family, socket_type: ErrorSocket(),
    )
    caplog.set_level("WARNING", logger="cybershield.port_scan")

    result = port_scan.scan_ports(AUTHORIZED_HOST, [80])

    assert result["unknown_ports"] == [80]
    assert "error_type=OSError" in caplog.text
    assert "errno=10051" in caplog.text
    assert "sensitive.example.test" not in caplog.text
    assert AUTHORIZED_HOST not in caplog.text


def test_socket_wait_respects_expired_total_deadline(monkeypatch):
    monkeypatch.setattr(port_scan.settings, "port_scanner_local_test_mode", True)
    monkeypatch.setattr(port_scan.settings, "debug", True)
    monkeypatch.setattr(port_scan.settings, "env", "development")
    sockets = install_sockets(monkeypatch, result=0)
    expired_deadline = time.monotonic() - 0.001

    state = port_scan._connect_to_port(
        [ipaddress.ip_address("127.0.0.1")],
        80,
        0.25,
        expired_deadline,
    )

    assert state == "unknown"
    assert sockets == []


def test_total_deadline_includes_dns_resolution(
    monkeypatch,
    authorized_settings,
):
    monkeypatch.setattr(port_scan, "PORT_SCAN_TOTAL_TIMEOUT_SECONDS", 0.01)

    def slow_resolution(*args, **kwargs):
        time.sleep(0.03)
        return public_dns_records()

    monkeypatch.setattr(port_scan, "_resolve_dns_addresses", slow_resolution)
    sockets = install_sockets(monkeypatch)

    with pytest.raises(port_scan.PortScanDeadlineExceeded):
        port_scan.scan_ports(AUTHORIZED_HOST, [80])

    assert sockets == []


def test_global_concurrency_limit_rejects_extra_scan(
    monkeypatch,
    authorized_settings,
):
    monkeypatch.setattr(port_scan, "_scan_slots", threading.BoundedSemaphore(1))
    resolution_started = threading.Event()
    release_resolution = threading.Event()

    def blocking_resolution(*args, **kwargs):
        resolution_started.set()
        release_resolution.wait(timeout=2)
        return public_dns_records()

    monkeypatch.setattr(port_scan, "_resolve_dns_addresses", blocking_resolution)
    install_sockets(monkeypatch)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(port_scan.scan_ports, AUTHORIZED_HOST, [80])
        assert resolution_started.wait(timeout=1)
        with pytest.raises(port_scan.PortScanConcurrencyLimitExceeded):
            port_scan.scan_ports(AUTHORIZED_HOST, [443])
        release_resolution.set()
        future.result(timeout=2)


def test_route_returns_504_when_total_deadline_expires(
    authenticated_client,
    monkeypatch,
    authorized_settings,
):
    monkeypatch.setattr(port_scan, "PORT_SCAN_TOTAL_TIMEOUT_SECONDS", 0.02)
    monkeypatch.setattr(scanners, "PORT_SCAN_TOTAL_TIMEOUT_SECONDS", 0.02)

    def slow_resolution(*args, **kwargs):
        time.sleep(0.06)
        return public_dns_records()

    monkeypatch.setattr(port_scan, "_resolve_dns_addresses", slow_resolution)

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": AUTHORIZED_HOST, "ports": [80]},
    )

    assert response.status_code == 504


def test_route_reports_global_concurrency_limit(
    authenticated_client,
    monkeypatch,
):
    def reject_scan(*args, **kwargs):
        raise port_scan.PortScanConcurrencyLimitExceeded("Scanner at capacity.")

    monkeypatch.setattr(scanners, "scan_ports", reject_scan)

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": AUTHORIZED_HOST, "ports": [80]},
    )

    assert response.status_code == 503
    assert response.headers["Retry-After"] == "1"


def test_authenticated_route_returns_scan_result(
    authenticated_client,
    monkeypatch,
):
    monkeypatch.setattr(
        scanners,
        "scan_ports",
        lambda target, ports, timeout: {
            "target": target,
            "requested_ports": ports,
            "open_ports": [ports[0]],
            "closed_ports": [],
            "blocked_ports": [],
            "unknown_ports": [],
            "results": [{"port": ports[0], "status": "open"}],
        },
    )

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": AUTHORIZED_HOST, "ports": [443]},
    )

    assert response.status_code == 200
    assert response.json()["open_ports"] == [443]
    assert response.json()["results"] == [{"port": 443, "status": "open"}]


def test_frontend_shaped_localhost_request_is_accepted_without_network_access(
    authenticated_client,
    monkeypatch,
):
    observed = {}

    def fake_scan(target, ports, timeout):
        observed.update(target=target, ports=ports, timeout=timeout)
        return {
            "target": target,
            "requested_ports": ports,
            "open_ports": [],
            "closed_ports": [],
            "blocked_ports": [],
            "unknown_ports": ports,
            "results": [{"port": port, "status": "unknown"} for port in ports],
        }

    monkeypatch.setattr(scanners, "scan_ports", fake_scan)

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": "127.0.0.1", "ports": [22, 80, 443], "timeout": 2.5},
    )

    assert response.status_code == 200
    assert observed == {
        "target": "127.0.0.1",
        "ports": [22, 80, 443],
        "timeout": 2.5,
    }
    assert response.json()["requested_ports"] == [22, 80, 443]


def test_api_accepts_maximum_port_count(authenticated_client, monkeypatch):
    ports = list(range(1, port_scan.PORT_SCAN_MAX_PORTS + 1))
    monkeypatch.setattr(
        scanners,
        "scan_ports",
        lambda target, requested, timeout: {
            "target": target,
            "requested_ports": requested,
            "open_ports": [],
            "closed_ports": requested,
            "blocked_ports": [],
            "unknown_ports": [],
            "results": [{"port": port, "status": "closed"} for port in requested],
        },
    )

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": AUTHORIZED_HOST, "ports": ports},
    )

    assert response.status_code == 200
    assert len(response.json()["requested_ports"]) == port_scan.PORT_SCAN_MAX_PORTS


def test_unauthorized_target_returns_forbidden(
    authenticated_client,
    monkeypatch,
):
    monkeypatch.setattr(port_scan.settings, "allowed_scan_hosts", [AUTHORIZED_HOST])

    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={"target": "other.example.test", "ports": [443]},
    )

    assert response.status_code == 403
    assert "ALLOWED_SCAN_HOSTS" in response.json()["error"]


def test_payload_cannot_override_user_or_global_authorization(
    authenticated_client,
    authorized_settings,
):
    response = authenticated_client.post(
        "/api/v1/scans/port",
        json={
            "target": AUTHORIZED_HOST,
            "ports": [443],
            "user_id": 82002,
            "allowed_scan_hosts": ["other.example.test"],
        },
    )

    assert response.status_code == 422


def test_global_allowlist_scans_are_persisted_to_the_authenticated_user(
    authenticated_client,
    authorized_settings,
    monkeypatch,
):
    current_user_id = [82011]
    saved_user_ids = []
    previous_override = app_main.dependency_overrides[get_current_user]
    app_main.dependency_overrides[get_current_user] = lambda: SimpleNamespace(
        id=current_user_id[0]
    )
    monkeypatch.setattr(
        scanners,
        "scan_ports",
        lambda target, ports, timeout: {
            "target": target,
            "requested_ports": ports,
            "open_ports": [],
            "closed_ports": ports,
            "blocked_ports": [],
            "unknown_ports": [],
            "results": [{"port": port, "status": "closed"} for port in ports],
        },
    )

    def capture_scan_owner(_db, user_id, *_args, **_kwargs):
        saved_user_ids.append(user_id)
        return SimpleNamespace(alert_persisted=True)

    monkeypatch.setattr(scanners, "save_scan", capture_scan_owner)
    payload = {"target": AUTHORIZED_HOST, "ports": [443]}

    try:
        first = authenticated_client.post("/api/v1/scans/port", json=payload)
        current_user_id[0] = 82012
        second = authenticated_client.post("/api/v1/scans/port", json=payload)
    finally:
        app_main.dependency_overrides[get_current_user] = previous_override

    assert first.status_code == second.status_code == 200
    assert saved_user_ids == [82011, 82012]


def test_rate_limit_is_per_authenticated_user(
    authenticated_client,
    monkeypatch,
):
    monkeypatch.setattr(port_scan, "PORT_SCAN_RATE_LIMIT", 1)
    monkeypatch.setattr(
        scanners,
        "scan_ports",
        lambda target, ports, timeout: {
            "target": target,
            "requested_ports": ports,
            "open_ports": [],
            "closed_ports": ports,
            "blocked_ports": [],
            "unknown_ports": [],
            "results": [{"port": port, "status": "closed"} for port in ports],
        },
    )
    payload = {"target": AUTHORIZED_HOST, "ports": [80]}

    first = authenticated_client.post("/api/v1/scans/port", json=payload)
    second = authenticated_client.post("/api/v1/scans/port", json=payload)

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0


@pytest.mark.parametrize("application", [app_main, legacy_app])
def test_both_entrypoints_apply_route_auth_and_share_result_contract(
    application,
    monkeypatch,
):
    previous_overrides = application.dependency_overrides.copy()
    application.dependency_overrides[get_current_user] = (
        lambda: SimpleNamespace(id=82002 if application is app_main else 82003)
    )
    monkeypatch.setattr(
        scanners,
        "save_scan",
        lambda *_args, **_kwargs: SimpleNamespace(alert_persisted=True),
    )
    monkeypatch.setattr(
        scanners,
        "scan_ports",
        lambda target, ports, timeout: {
            "target": target,
            "requested_ports": ports,
            "open_ports": [],
            "closed_ports": [],
            "blocked_ports": [],
            "unknown_ports": ports,
            "results": [{"port": port, "status": "unknown"} for port in ports],
        },
    )
    try:
        with TestClient(application) as client:
            response = client.post(
                "/api/v1/scans/port",
                json={"target": AUTHORIZED_HOST, "ports": [443]},
            )
    finally:
        application.dependency_overrides.clear()
        application.dependency_overrides.update(previous_overrides)

    assert response.status_code == 200
    assert response.json()["unknown_ports"] == [443]


@pytest.mark.parametrize("application", [app_main, legacy_app])
def test_both_entrypoints_enforce_port_scan_body_limit(application):
    with TestClient(application) as client:
        response = client.post(
            "/api/v1/scans/port",
            content=b'{"padding":"' + b"x" * (16 * 1024) + b'"}',
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 413
    assert "Port scan request" in response.json()["error"]
