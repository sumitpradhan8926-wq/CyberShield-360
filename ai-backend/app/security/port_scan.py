from __future__ import annotations

import errno
import ipaddress
import logging
import re
import select
import socket
import threading
import time
from collections import defaultdict, deque

import dns.exception
import dns.resolver

from app.config import settings

logger = logging.getLogger("cybershield.port_scan")

PORT_SCAN_TOTAL_TIMEOUT_SECONDS = 12.0
PORT_SCAN_DNS_QUERY_TIMEOUT_SECONDS = 0.75
PORT_SCAN_PER_PORT_TIMEOUT_SECONDS = 2.5
PORT_SCAN_MAX_PORTS = 100
PORT_SCAN_MAX_DNS_ADDRESSES = 16
PORT_SCAN_MAX_CONCURRENCY = 4
PORT_SCAN_RATE_LIMIT = 5
PORT_SCAN_RATE_WINDOW_SECONDS = 60

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CLOUD_METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_rate_lock = threading.Lock()
_user_requests: dict[int, deque[float]] = defaultdict(deque)
_scan_slots = threading.BoundedSemaphore(PORT_SCAN_MAX_CONCURRENCY)

_PENDING_CONNECT_ERRNOS = {
    code
    for code in (
        getattr(errno, "EINPROGRESS", None),
        getattr(errno, "EWOULDBLOCK", None),
        getattr(errno, "EALREADY", None),
        getattr(socket, "WSAEINPROGRESS", None),
        getattr(socket, "WSAEWOULDBLOCK", None),
        getattr(socket, "WSAEALREADY", None),
    )
    if isinstance(code, int)
}
_CONNECTION_REFUSED_ERRNOS = {
    code
    for code in (
        errno.ECONNREFUSED,
        getattr(socket, "WSAECONNREFUSED", 10061),
    )
    if isinstance(code, int)
}


class InvalidPortScanTarget(ValueError):
    pass


class UnauthorizedPortScanTarget(PermissionError):
    pass


class UnsafePortScanTarget(PermissionError):
    pass


class PortScanResolutionError(RuntimeError):
    pass


class InvalidPortList(ValueError):
    pass


class PortScanDeadlineExceeded(TimeoutError):
    pass


class PortScanConcurrencyLimitExceeded(Exception):
    pass


class PortScanRateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__("Port scan rate limit exceeded. Please try again later.")


def normalize_target(target: str) -> str:
    if not isinstance(target, str):
        raise InvalidPortScanTarget("Enter a hostname or IP address.")

    candidate = target.strip()
    if (
        not candidate
        or len(candidate) > 253
        or any(character.isspace() for character in candidate)
        or any(character in candidate for character in "/?#@\\%[]")
    ):
        raise InvalidPortScanTarget(
            "Enter a hostname or plain IP address, not a URL, port, or scoped address."
        )

    candidate = candidate.lower()
    if candidate.endswith(".."):
        raise InvalidPortScanTarget("The target hostname is malformed.")
    if candidate.endswith("."):
        candidate = candidate[:-1]

    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        try:
            candidate = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise InvalidPortScanTarget("The target hostname is invalid.") from exc

        labels = candidate.split(".")
        if (
            len(candidate) > 253
            or (len(labels) < 2 and candidate != "localhost")
            or any(not _HOST_LABEL.fullmatch(label) for label in labels)
            or all(label.isdigit() for label in labels)
        ):
            raise InvalidPortScanTarget(
                "Enter a valid fully qualified hostname or IP address."
            )
        return candidate

    return str(address)


def _configured_hosts() -> set[str]:
    configured: set[str] = set()
    for host in settings.allowed_scan_hosts:
        try:
            configured.add(normalize_target(host))
        except InvalidPortScanTarget:
            continue
    return configured


def _local_test_mode_enabled() -> bool:
    environment = settings.env.strip().lower()
    return (
        settings.port_scanner_local_test_mode
        and settings.debug
        and environment not in {"production", "prod"}
    )


def _is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped

    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
        and address not in _CLOUD_METADATA_ADDRESSES
    )


def _check_allowlist(candidate: str) -> None:
    if _local_test_mode_enabled() and candidate in {"127.0.0.1", "::1"}:
        return
    if candidate == "localhost" or candidate.endswith(".localhost"):
        raise UnsafePortScanTarget("Localhost and loopback targets cannot be scanned.")
    if candidate not in _configured_hosts():
        raise UnauthorizedPortScanTarget(
            "The target is not in the server's ALLOWED_SCAN_HOSTS authorization list."
        )


def _resolve_authorized_addresses(
    candidate: str,
    deadline: float,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        literal = ipaddress.ip_address(candidate)
    except ValueError:
        if time.monotonic() >= deadline:
            raise PortScanDeadlineExceeded("The port scan exceeded its total time limit.")
        try:
            resolved_addresses = _resolve_dns_addresses(candidate, deadline)
        except PortScanDeadlineExceeded:
            raise
        except UnsafePortScanTarget:
            raise
        except PortScanResolutionError:
            raise
        except (dns.exception.DNSException, OSError) as exc:
            raise PortScanResolutionError(
                "The authorized target could not be resolved."
            ) from exc
        if time.monotonic() >= deadline:
            raise PortScanDeadlineExceeded("The port scan exceeded its total time limit.")

        addresses: dict[tuple[int, int], ipaddress.IPv4Address | ipaddress.IPv6Address] = {}
        for resolved_address in resolved_addresses:
            try:
                address = (
                    resolved_address
                    if isinstance(
                        resolved_address,
                        (ipaddress.IPv4Address, ipaddress.IPv6Address),
                    )
                    else ipaddress.ip_address(str(resolved_address))
                )
                if "%" in str(address):
                    raise ValueError("Scoped addresses are not supported.")
            except (TypeError, ValueError) as exc:
                raise PortScanResolutionError(
                    "The target returned an invalid DNS address."
                ) from exc

            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if not _is_public_address(address):
                raise UnsafePortScanTarget(
                    "The target resolves to a private, reserved, or otherwise unsafe address."
                )
            addresses[(address.version, int(address))] = address
            if len(addresses) > PORT_SCAN_MAX_DNS_ADDRESSES:
                raise PortScanResolutionError(
                    "The target returned too many DNS addresses to scan safely."
                )
    else:
        if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped is not None:
            literal = literal.ipv4_mapped
        if _local_test_mode_enabled() and str(literal) in {"127.0.0.1", "::1"}:
            addresses = {(literal.version, int(literal)): literal}
        elif _local_test_mode_enabled() and literal.is_loopback:
            raise UnsafePortScanTarget(
                "Local test mode permits only 127.0.0.1 and ::1."
            )
        else:
            if not _is_public_address(literal):
                raise UnsafePortScanTarget(
                    "Private, loopback, link-local, reserved, multicast, unspecified, and metadata addresses cannot be scanned."
                )
            addresses = {(literal.version, int(literal)): literal}

    if not addresses:
        raise PortScanResolutionError("The authorized target has no usable DNS addresses.")
    return [addresses[key] for key in sorted(addresses)]


def _resolve_dns_addresses(
    target: str,
    deadline: float,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        resolver = dns.resolver.Resolver(configure=True)
    except (dns.exception.DNSException, OSError) as exc:
        raise PortScanResolutionError("The system DNS resolver is unavailable.") from exc

    resolver.timeout = PORT_SCAN_DNS_QUERY_TIMEOUT_SECONDS
    resolver.lifetime = PORT_SCAN_DNS_QUERY_TIMEOUT_SECONDS
    addresses: dict[tuple[int, int], ipaddress.IPv4Address | ipaddress.IPv6Address] = {}
    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PortScanDeadlineExceeded("The port scan exceeded its total time limit.")
        try:
            answer = resolver.resolve(
                target,
                record_type,
                lifetime=min(PORT_SCAN_DNS_QUERY_TIMEOUT_SECONDS, remaining),
                search=False,
            )
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN as exc:
            raise PortScanResolutionError(
                "The authorized target does not resolve."
            ) from exc
        except dns.exception.Timeout as exc:
            if time.monotonic() >= deadline:
                raise PortScanDeadlineExceeded(
                    "The port scan exceeded its total time limit."
                ) from exc
            raise PortScanResolutionError("The target DNS query timed out.") from exc
        except (dns.resolver.NoNameservers, dns.exception.DNSException, OSError) as exc:
            raise PortScanResolutionError(
                "The authorized target could not be resolved."
            ) from exc

        rrset = getattr(answer, "rrset", answer)
        for record in rrset or ():
            try:
                address = ipaddress.ip_address(str(record))
            except ValueError as exc:
                raise PortScanResolutionError(
                    "The target returned an invalid DNS address."
                ) from exc
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if not _is_public_address(address):
                raise UnsafePortScanTarget(
                    "The target resolves to a private, reserved, or otherwise unsafe address."
                )
            addresses[(address.version, int(address))] = address
            if len(addresses) > PORT_SCAN_MAX_DNS_ADDRESSES:
                raise PortScanResolutionError(
                    "The target returned too many DNS addresses to scan safely."
                )

    return [addresses[key] for key in sorted(addresses)]


def is_authorized_target(target: str) -> bool:
    try:
        candidate = normalize_target(target)
        _check_allowlist(candidate)
        _resolve_authorized_addresses(
            candidate,
            time.monotonic() + PORT_SCAN_TOTAL_TIMEOUT_SECONDS,
        )
    except (
        InvalidPortScanTarget,
        UnauthorizedPortScanTarget,
        UnsafePortScanTarget,
        PortScanResolutionError,
        PortScanDeadlineExceeded,
    ):
        return False
    return True


def enforce_port_scan_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - PORT_SCAN_RATE_WINDOW_SECONDS
    with _rate_lock:
        requests = _user_requests[user_id]
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= PORT_SCAN_RATE_LIMIT:
            retry_after = max(
                1,
                int(requests[0] + PORT_SCAN_RATE_WINDOW_SECONDS - now + 0.999),
            )
            raise PortScanRateLimitExceeded(retry_after)
        requests.append(now)


def _validate_ports(ports: list[int]) -> list[int]:
    if not isinstance(ports, list) or not 1 <= len(ports) <= PORT_SCAN_MAX_PORTS:
        raise InvalidPortList(
            f"Provide between 1 and {PORT_SCAN_MAX_PORTS} ports per request."
        )
    if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise InvalidPortList("Every port must be an integer from 1 to 65535.")
    if len(set(ports)) != len(ports):
        raise InvalidPortList("Duplicate ports are not allowed.")
    return list(ports)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise PortScanDeadlineExceeded("The port scan exceeded its total time limit.")
    return remaining


def _log_socket_error(
    port: int,
    phase: str,
    *,
    error_code: int | None = None,
    exc: OSError | TimeoutError | None = None,
    classification: str | None = None,
) -> None:
    logger.warning(
        "Port scan socket outcome port=%s phase=%s error_type=%s errno=%s winerror=%s error_code=%s classification=%s",
        port,
        phase,
        type(exc).__name__ if exc is not None else "SocketError",
        getattr(exc, "errno", None) if exc is not None else None,
        getattr(exc, "winerror", None) if exc is not None else None,
        error_code,
        classification,
    )


def _connect_to_port(
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    port: int,
    timeout: float,
    deadline: float,
) -> str:
    port_deadline = min(deadline, time.monotonic() + timeout)
    saw_refused = False
    saw_unknown = False
    diagnostics: list[tuple[str, int | None, OSError | TimeoutError | None]] = []

    def finish(state: str) -> str:
        for phase, error_code, exc in diagnostics:
            _log_socket_error(
                port,
                phase,
                error_code=error_code,
                exc=exc,
                classification=state,
            )
        logger.debug("Port scan classification port=%s status=%s", port, state)
        return state

    for address in addresses:
        remaining = min(
            port_deadline - time.monotonic(),
            deadline - time.monotonic(),
        )
        if remaining <= 0:
            saw_unknown = True
            break
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        sockaddr = (
            (str(address), port)
            if address.version == 4
            else (str(address), port, 0, 0)
        )
        phase = "socket_setup"
        wait_timed_out = False
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.setblocking(False)
                phase = "connect_ex"
                result = sock.connect_ex(sockaddr)
                if result in _PENDING_CONNECT_ERRNOS:
                    while True:
                        remaining = min(
                            port_deadline - time.monotonic(),
                            deadline - time.monotonic(),
                        )
                        if remaining <= 0:
                            saw_unknown = True
                            wait_timed_out = True
                            diagnostics.append(("connect_wait_timeout", result, None))
                            break
                        try:
                            phase = "select"
                            _, writable, exceptional = select.select(
                                [], [sock], [sock], remaining
                            )
                        except InterruptedError:
                            continue
                        if not writable and not exceptional:
                            saw_unknown = True
                            wait_timed_out = True
                            diagnostics.append(("connect_wait_timeout", result, None))
                            break
                        phase = "so_error"
                        result = sock.getsockopt(
                            socket.SOL_SOCKET,
                            socket.SO_ERROR,
                        )
                        break
        except (OSError, TimeoutError) as exc:
            diagnostics.append((phase, None, exc))
            if any(
                code in _CONNECTION_REFUSED_ERRNOS
                for code in (getattr(exc, "errno", None), getattr(exc, "winerror", None))
            ):
                saw_refused = True
            else:
                saw_unknown = True
            continue

        if wait_timed_out:
            continue
        if result == 0:
            return finish("open")
        if result in _CONNECTION_REFUSED_ERRNOS:
            saw_refused = True
            diagnostics.append((phase, result, None))
        else:
            saw_unknown = True
            diagnostics.append((phase, result, None))

    if saw_refused and not saw_unknown:
        return finish("closed")
    return finish("unknown")


def get_port_state(host: str, port: int, timeout: float = 1.0) -> str:
    try:
        candidate = normalize_target(host)
        _check_allowlist(candidate)
        addresses = _resolve_authorized_addresses(
            candidate,
            time.monotonic() + PORT_SCAN_TOTAL_TIMEOUT_SECONDS,
        )
        valid_ports = _validate_ports([port])
        if not 0 < timeout <= PORT_SCAN_PER_PORT_TIMEOUT_SECONDS:
            return "invalid"
        return _connect_to_port(
            addresses,
            valid_ports[0],
            timeout,
            time.monotonic() + PORT_SCAN_TOTAL_TIMEOUT_SECONDS,
        )
    except (
        InvalidPortScanTarget,
        UnauthorizedPortScanTarget,
        UnsafePortScanTarget,
        PortScanResolutionError,
        InvalidPortList,
    ):
        return "blocked"
    except PortScanDeadlineExceeded:
        return "unknown"


def scan_ports(target: str, ports: list[int], timeout: float = 1.0) -> dict:
    candidate = normalize_target(target)
    _check_allowlist(candidate)
    valid_ports = _validate_ports(ports)
    if not 0 < timeout <= PORT_SCAN_PER_PORT_TIMEOUT_SECONDS:
        raise InvalidPortList(
            f"Per-port timeout must be greater than zero and at most {PORT_SCAN_PER_PORT_TIMEOUT_SECONDS} seconds."
        )
    if not _scan_slots.acquire(blocking=False):
        raise PortScanConcurrencyLimitExceeded(
            "The port scanner is at capacity. Try again shortly."
        )

    deadline = time.monotonic() + PORT_SCAN_TOTAL_TIMEOUT_SECONDS
    try:
        addresses = _resolve_authorized_addresses(candidate, deadline)
        results = []
        for index, port in enumerate(valid_ports):
            try:
                _remaining(deadline)
            except PortScanDeadlineExceeded:
                results.extend(
                    {"port": remaining_port, "status": "unknown"}
                    for remaining_port in valid_ports[index:]
                )
                break
            state = _connect_to_port(addresses, port, timeout, deadline)
            results.append({"port": port, "status": state})

        open_ports = [result["port"] for result in results if result["status"] == "open"]
        closed_ports = [result["port"] for result in results if result["status"] == "closed"]
        blocked_ports = [result["port"] for result in results if result["status"] == "blocked"]
        unknown_ports = [result["port"] for result in results if result["status"] == "unknown"]

        return {
            "target": candidate,
            "requested_ports": valid_ports,
            "open_ports": open_ports,
            "closed_ports": closed_ports,
            "blocked_ports": blocked_ports,
            "unknown_ports": unknown_ports,
            "results": results,
        }
    finally:
        _scan_slots.release()
