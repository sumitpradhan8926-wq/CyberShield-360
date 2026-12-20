from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import certifi

MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 5
MAX_RESPONSE_HEADER_BYTES = 16 * 1024
DNS_TIMEOUT_SECONDS = 3.0
CONNECTION_TIMEOUT_SECONDS = 3.0
READ_TIMEOUT_SECONDS = 5.0
REQUEST_TIMEOUT_SECONDS = READ_TIMEOUT_SECONDS
TOTAL_TIMEOUT_SECONDS = 15.0

_HOST_LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SECURITY_HEADERS = {
    "Strict-Transport-Security": (
        "Only applies to HTTPS responses; it tells browsers to require HTTPS.",
        8,
    ),
    "Content-Security-Policy": (
        "Restricts the sources from which a browser may load content.",
        8,
    ),
    "X-Content-Type-Options": (
        "Prevents browsers from guessing a response's content type.",
        5,
    ),
    "X-Frame-Options": (
        "Helps prevent the site from being embedded in a frame.",
        5,
    ),
    "Referrer-Policy": (
        "Controls how much referrer information browsers send.",
        4,
    ),
    "Permissions-Policy": (
        "Restricts browser features available to the page.",
        3,
    ),
}


class UnsafeWebsiteTarget(ValueError):
    """Raised when a URL resolves to a destination that must not be contacted."""


class WebsiteScanError(RuntimeError):
    """Raised when a safe website request cannot be completed."""

    error_code = "website_scan_error"

    def __init__(self, message: str, error_code: str | None = None):
        super().__init__(message)
        if error_code:
            self.error_code = error_code


class DNSResolutionTimeout(WebsiteScanError):
    error_code = "dns_timeout"


class DNSResolutionError(WebsiteScanError):
    error_code = "dns_error"


class ConnectionTimeout(WebsiteScanError):
    error_code = "connection_timeout"


class HTTPTimeout(WebsiteScanError):
    error_code = "http_timeout"


class TLSConnectionError(WebsiteScanError):
    error_code = "tls_error"


@dataclass(frozen=True)
class WebsiteTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    request_target: str
    host_header: str


def parse_website_url(value: str) -> WebsiteTarget:
    candidate = value.strip()
    if not candidate:
        raise UnsafeWebsiteTarget("Enter a website URL.")
    if len(candidate) > MAX_URL_LENGTH:
        raise UnsafeWebsiteTarget(
            f"URL must be {MAX_URL_LENGTH} characters or fewer."
        )
    if any(character.isspace() or ord(character) < 32 for character in candidate):
        raise UnsafeWebsiteTarget("URL must not contain whitespace or control characters.")
    if re.match(r"^https?:/(?!/)", candidate, flags=re.IGNORECASE):
        raise UnsafeWebsiteTarget("URL scheme must be followed by '://'.")

    has_hierarchical_scheme = re.match(
        r"^[a-z][a-z0-9+.-]*://", candidate, flags=re.IGNORECASE
    )
    if not has_hierarchical_scheme:
        scheme_match = re.match(
            r"^[a-z][a-z0-9+.-]*:", candidate, flags=re.IGNORECASE
        )
        is_host_with_port = re.match(r"^[^/?#]+:\d+(?:[/?#]|$)", candidate)
        if scheme_match and not is_host_with_port:
            raise UnsafeWebsiteTarget("Only http and https URL schemes are supported.")
        candidate = f"https://{candidate}"

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        explicit_port = parsed.port
    except ValueError as exc:
        raise UnsafeWebsiteTarget(f"Invalid website URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeWebsiteTarget("Only http and https URLs are supported.")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeWebsiteTarget("URLs containing user credentials are not allowed.")
    if not hostname:
        raise UnsafeWebsiteTarget("URL must include a hostname.")

    try:
        ip_address = ipaddress.ip_address(hostname)
        normalized_host = ip_address.compressed
        is_ipv6 = ip_address.version == 6
    except ValueError:
        try:
            normalized_host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise UnsafeWebsiteTarget("URL hostname is invalid.") from exc
        if (
            not normalized_host
            or len(normalized_host) > 253
            or any(
                not _HOST_LABEL_PATTERN.fullmatch(label)
                for label in normalized_host.split(".")
            )
        ):
            raise UnsafeWebsiteTarget("URL hostname is invalid.")
        if (
            normalized_host.count(".") > 0
            and all(label.isdigit() for label in normalized_host.split("."))
        ):
            raise UnsafeWebsiteTarget("URL contains an invalid IP address.")
        is_ipv6 = False

    expected_port = 443 if scheme == "https" else 80
    if explicit_port not in (None, expected_port):
        raise UnsafeWebsiteTarget(
            "Only the standard HTTP (80) and HTTPS (443) ports are allowed."
        )

    port = expected_port
    host_header = f"[{normalized_host}]" if is_ipv6 else normalized_host
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="/?%:@!$&'()*+,;=-._~")
    request_target = path + (f"?{query}" if query else "")
    normalized_url = urlunsplit((scheme, host_header, path, query, ""))
    return WebsiteTarget(
        url=normalized_url,
        scheme=scheme,
        hostname=normalized_host,
        port=port,
        request_target=request_target,
        host_header=host_header,
    )


def _is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_reserved
        and not address.is_multicast
        and not address.is_unspecified
    )


async def _resolve_public_addresses(target: WebsiteTarget) -> list[str]:
    try:
        literal_address = ipaddress.ip_address(target.hostname)
    except ValueError:
        literal_address = None

    if literal_address is not None:
        addresses = [literal_address]
    else:
        loop = asyncio.get_running_loop()
        try:
            records = await asyncio.wait_for(
                loop.getaddrinfo(
                    target.hostname,
                    target.port,
                    type=socket.SOCK_STREAM,
                ),
                timeout=DNS_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            raise DNSResolutionTimeout(
                "DNS resolution timed out. The website hostname could not be resolved.",
                "dns_timeout",
            )
        except socket.gaierror as exc:
            raise DNSResolutionError(
                "DNS resolution failed. The website hostname could not be resolved.",
                "dns_error",
            ) from exc
        except OSError as exc:
            raise DNSResolutionError(
                "DNS resolution failed. The website hostname could not be resolved.",
                "dns_error",
            ) from exc
        addresses = list(
            {
                ipaddress.ip_address(record[4][0].split("%", 1)[0])
                for record in records
            }
        )

    if not addresses:
        raise WebsiteScanError("The hostname did not resolve to an IP address.")
    if any(not _is_public_address(address) for address in addresses):
        raise UnsafeWebsiteTarget(
            "The hostname resolves to a non-public IP address; the request was blocked."
        )
    ordered_addresses = sorted(
        addresses,
        key=lambda address: (address.version != 6, address.compressed),
    )
    return [address.compressed for address in ordered_addresses]


def _certificate_details(ssl_object: ssl.SSLObject, hostname: str) -> dict[str, object]:
    certificate = ssl_object.getpeercert()
    expiry_text = certificate.get("notAfter")
    expires = None
    days_remaining = None
    if expiry_text:
        expiry_timestamp = ssl.cert_time_to_seconds(expiry_text)
        expiry = datetime.fromtimestamp(expiry_timestamp, tz=timezone.utc)
        expires = expiry.isoformat()
        days_remaining = int(
            (expiry - datetime.now(timezone.utc)).total_seconds() // 86400
        )

    return {
        "enabled": True,
        "valid": True,
        "hostname": hostname,
        "issuer": _format_certificate_name(certificate.get("issuer", ())),
        "subject": _format_certificate_name(certificate.get("subject", ())),
        "expires": expires,
        "days_remaining": days_remaining,
        "error": None,
    }


def _create_tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=certifi.where())
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _format_certificate_name(name: tuple) -> str | None:
    values = [
        f"{key}={value}"
        for group in name
        for key, value in group
    ]
    return ", ".join(values) or None


async def _read_response_headers(
    reader: asyncio.StreamReader,
) -> tuple[int, str, dict[str, str]]:
    try:
        status_line = await asyncio.wait_for(
            reader.readline(), timeout=READ_TIMEOUT_SECONDS
        )
        if not status_line or len(status_line) > 8192:
            raise WebsiteScanError("The website returned an invalid HTTP status line.")
        status_parts = status_line.decode("latin-1").strip().split(" ", 2)
        if (
            len(status_parts) < 2
            or not status_parts[0].startswith("HTTP/")
            or not status_parts[1].isdigit()
        ):
            raise WebsiteScanError("The website returned an invalid HTTP status line.")
        status_code = int(status_parts[1])
        http_version = status_parts[0][5:]

        headers: dict[str, str] = {}
        total_bytes = len(status_line)
        while True:
            line = await asyncio.wait_for(
                reader.readline(), timeout=READ_TIMEOUT_SECONDS
            )
            total_bytes += len(line)
            if total_bytes > MAX_RESPONSE_HEADER_BYTES:
                raise WebsiteScanError("The website response headers exceed the size limit.")
            if line in {b"\r\n", b"\n"}:
                break
            if not line:
                raise WebsiteScanError("The website returned incomplete HTTP headers.")
            name, separator, value = line.partition(b":")
            if not separator:
                raise WebsiteScanError("The website returned malformed HTTP headers.")
            header_name = name.decode("latin-1").strip().lower()
            header_value = value.decode("latin-1").strip()
            if header_name:
                headers[header_name] = (
                    f"{headers[header_name]}, {header_value}"
                    if header_name in headers
                    else header_value
                )
        return status_code, http_version, headers
    except asyncio.TimeoutError as exc:
        raise HTTPTimeout(
            "The HTTP server did not return response headers before the read deadline.",
            "http_timeout",
        ) from exc
    except (ValueError, asyncio.LimitOverrunError) as exc:
        raise WebsiteScanError("The website returned oversized or invalid headers.") from exc


async def _request_once(
    target: WebsiteTarget,
    addresses: list[str],
    method: str = "HEAD",
) -> dict[str, object]:
    context = _create_tls_context() if target.scheme == "https" else None
    last_error: Exception | None = None

    for address in addresses:
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    address,
                    target.port,
                    ssl=context,
                    server_hostname=target.hostname if context else None,
                    limit=MAX_RESPONSE_HEADER_BYTES,
                ),
                timeout=CONNECTION_TIMEOUT_SECONDS,
            )
            ssl_object = writer.get_extra_info("ssl_object")
            ssl_details = (
                _certificate_details(ssl_object, target.hostname)
                if ssl_object is not None
                else None
            )
            request = (
                f"{method} {target.request_target} HTTP/1.1\r\n"
                f"Host: {target.host_header}\r\n"
                "User-Agent: CyberShield360-WebsiteChecker/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n"
            )
            if method == "GET":
                request += "Range: bytes=0-0\r\n"
            writer.write((request + "\r\n").encode("ascii"))
            await asyncio.wait_for(
                writer.drain(), timeout=CONNECTION_TIMEOUT_SECONDS
            )
            status_code, http_version, headers = await _read_response_headers(reader)
            return {
                "url": target.url,
                "status_code": status_code,
                "method": method,
                "http_version": http_version,
                "headers": headers,
                "ip_address": address,
                "ssl": ssl_details,
            }
        except ssl.SSLCertVerificationError:
            raise
        except asyncio.TimeoutError as exc:
            last_error = (
                TLSConnectionError(
                    "The TLS handshake timed out.",
                    "tls_error",
                )
                if context is not None
                else ConnectionTimeout(
                    "The HTTP connection timed out.",
                    "connection_timeout",
                )
            )
        except ssl.SSLError as exc:
            last_error = TLSConnectionError(
                "The TLS handshake failed or was rejected.",
                "tls_error",
            )
        except OSError as exc:
            last_error = ConnectionTimeout(
                "The HTTP or HTTPS connection failed.",
                "connection_timeout",
            )
        except WebsiteScanError as exc:
            last_error = exc
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError, ssl.SSLError):
                    await writer.wait_closed()

    if last_error is None:
        raise WebsiteScanError("Unable to connect to the website.")
    if isinstance(last_error, WebsiteScanError):
        raise last_error
    raise WebsiteScanError(
        f"Unable to complete the website request ({type(last_error).__name__})."
    ) from last_error


async def _request_with_head_fallback(
    target: WebsiteTarget,
    addresses: list[str],
) -> dict[str, object]:
    try:
        response = await _request_once(target, addresses, method="HEAD")
    except (HTTPTimeout, ConnectionTimeout):
        response = await _request_once(target, addresses, method="GET")
    if response["status_code"] in {405, 501}:
        response = await _request_once(target, addresses, method="GET")
    return response


async def _request_chain(
    initial_target: WebsiteTarget,
) -> tuple[
    WebsiteTarget,
    dict[str, object] | None,
    dict[str, object],
    list[dict[str, object]],
    dict[str, str] | None,
]:
    current = initial_target
    addresses = await _resolve_public_addresses(current)
    visited = {current.url}
    redirects: list[dict[str, object]] = []
    ssl_details: dict[str, object] = {
        "enabled": False,
        "valid": False,
        "hostname": current.hostname,
        "issuer": None,
        "subject": None,
        "expires": None,
        "days_remaining": None,
        "error": None,
    }
    response: dict[str, object] | None = None
    blocked_redirect: dict[str, str] | None = None

    for redirect_number in range(MAX_REDIRECTS + 1):
        try:
            response = await _request_with_head_fallback(current, addresses)
        except ssl.SSLCertVerificationError as exc:
            ssl_details.update(
                {
                    "enabled": True,
                    "valid": False,
                    "hostname": current.hostname,
                    "error": getattr(exc, "verify_message", None)
                    or str(exc)
                    or "TLS certificate validation failed.",
                }
            )
            if redirect_number:
                blocked_redirect = {
                    "url": current.url,
                    "reason": "Redirect was not followed because TLS certificate validation failed.",
                }
            break
        except WebsiteScanError as exc:
            if redirect_number == 0:
                raise
            blocked_redirect = {
                "url": current.url,
                "reason": f"Redirect was not completed: {exc}",
            }
            break

        response_ssl = response.get("ssl")
        if isinstance(response_ssl, dict):
            ssl_details = response_ssl

        status_code = response["status_code"]
        headers = response["headers"]
        location = headers.get("location") if isinstance(headers, dict) else None
        if status_code not in _REDIRECT_STATUSES or not location:
            break
        if redirect_number == MAX_REDIRECTS:
            blocked_redirect = {
                "url": urljoin(current.url, location),
                "reason": f"Redirect limit of {MAX_REDIRECTS} was reached.",
            }
            break

        destination_text = urljoin(current.url, location)
        try:
            destination = parse_website_url(destination_text)
            if current.scheme == "https" and destination.scheme != "https":
                raise UnsafeWebsiteTarget("HTTPS-to-HTTP downgrade redirects are blocked.")
            if destination.url in visited:
                raise UnsafeWebsiteTarget("Redirect loop detected.")
            destination_addresses = await _resolve_public_addresses(destination)
        except (UnsafeWebsiteTarget, WebsiteScanError, asyncio.TimeoutError) as exc:
            blocked_redirect = {
                "url": destination_text[:MAX_URL_LENGTH],
                "reason": str(exc),
            }
            break

        redirects.append(
            {
                "from": current.url,
                "to": destination.url,
                "status_code": status_code,
            }
        )
        current = destination
        addresses = destination_addresses
        visited.add(current.url)

    return current, response, ssl_details, redirects, blocked_redirect


async def _probe_https(target: WebsiteTarget) -> dict[str, object]:
    https_target = parse_website_url(
        urlunsplit(
            (
                "https",
                target.host_header,
                target.request_target.split("?", 1)[0],
                target.request_target.split("?", 1)[1]
                if "?" in target.request_target
                else "",
                "",
            )
        )
    )
    try:
        addresses = await _resolve_public_addresses(https_target)
        response = await _request_with_head_fallback(https_target, addresses)
        certificate = response.get("ssl")
        if isinstance(certificate, dict):
            return certificate
    except ssl.SSLCertVerificationError as exc:
        return {
            "enabled": True,
            "valid": False,
            "hostname": https_target.hostname,
            "issuer": None,
            "subject": None,
            "expires": None,
            "days_remaining": None,
            "error": getattr(exc, "verify_message", None)
            or str(exc)
            or "TLS certificate validation failed.",
        }
    except (UnsafeWebsiteTarget, WebsiteScanError, asyncio.TimeoutError) as exc:
        return {
            "enabled": False,
            "valid": False,
            "hostname": https_target.hostname,
            "issuer": None,
            "subject": None,
            "expires": None,
            "days_remaining": None,
            "error": str(exc),
        }
    return {
        "enabled": False,
        "valid": False,
        "hostname": https_target.hostname,
        "issuer": None,
        "subject": None,
        "expires": None,
        "days_remaining": None,
        "error": "HTTPS did not return verifiable certificate information.",
    }


def _security_header_results(
    response_headers: dict[str, str],
    response_available: bool,
    response_is_https: bool,
) -> dict[str, dict[str, object]]:
    normalized_headers: dict[str, str] = {}
    for name, value in response_headers.items():
        normalized_name = str(name).strip().lower()
        if not normalized_name:
            continue
        header_value = str(value)
        normalized_headers[normalized_name] = (
            f"{normalized_headers[normalized_name]}, {header_value}"
            if normalized_name in normalized_headers
            else header_value
        )
    results = {}
    for name, (description, _) in _SECURITY_HEADERS.items():
        present = name.lower() in normalized_headers
        report_only = (
            name == "Content-Security-Policy"
            and "content-security-policy-report-only" in normalized_headers
        )
        report_only_value = (
            normalized_headers.get("content-security-policy-report-only")
            if report_only
            else None
        )
        applicable = response_available and (
            name != "Strict-Transport-Security" or response_is_https
        )
        if present:
            explanation = f"Header present. {description}"
        elif report_only:
            explanation = (
                "A Content-Security-Policy-Report-Only header was observed, "
                "but report-only policies are not enforced."
            )
        elif applicable:
            explanation = f"Header missing. {description}"
        else:
            explanation = (
                "Not evaluated because no applicable HTTP response headers were available."
            )
        results[name] = {
            "present": present,
            "value": normalized_headers.get(name.lower()),
            "applicable": applicable,
            "report_only": report_only,
            "report_only_value": report_only_value,
            "explanation": explanation,
        }
    return results


async def analyze_website(url: str) -> dict[str, object]:
    started_at = time.monotonic()
    initial_target = parse_website_url(url)
    _, response, ssl_details, redirects, blocked_redirect = await _request_chain(
        initial_target
    )

    if initial_target.scheme == "http" and not ssl_details["enabled"]:
        ssl_details = await _probe_https(initial_target)

    https_available = bool(ssl_details["enabled"])
    response_headers = response["headers"] if response else {}
    if not isinstance(response_headers, dict):
        response_headers = {}
    final_url = str(response["url"]) if response else initial_target.url
    response_target = parse_website_url(final_url)
    security_headers = _security_header_results(
        response_headers,
        response is not None,
        response_target.scheme == "https",
    )
    status_code = response["status_code"] if response else None
    ip_address = response["ip_address"] if response else None
    http_version = response["http_version"] if response else None
    server_info = {
        "server": response_headers.get("server"),
        "powered_by": response_headers.get("x-powered-by"),
        "content_type": response_headers.get("content-type"),
        "content_length": response_headers.get("content-length"),
        "http_version": http_version,
        "response_body_read": False,
        "max_response_header_bytes": MAX_RESPONSE_HEADER_BYTES,
    }
    security_response_headers = {}
    for name, details in security_headers.items():
        if details["present"]:
            security_response_headers[name] = details["value"]
    content_security_policy = security_headers["Content-Security-Policy"]
    if content_security_policy["report_only"]:
        security_response_headers["Content-Security-Policy-Report-Only"] = (
            content_security_policy["report_only_value"]
        )

    findings: list[dict[str, object]] = []
    recommendations: list[str] = []
    risk_score = 0

    def add_finding(
        severity: str,
        issue: str,
        explanation: str,
        recommendation: str,
        points: int,
        header_name: str | None = None,
        observed: str | None = None,
    ) -> None:
        nonlocal risk_score
        finding = {
            "severity": severity,
            "issue": issue,
            "explanation": explanation,
            "recommendation": recommendation,
            "score_contribution": points,
        }
        if header_name:
            finding["header_name"] = header_name
        if observed:
            finding["observed"] = observed
        findings.append(finding)
        recommendations.append(recommendation)
        risk_score += points

    if not https_available:
        add_finding(
            "high",
            "HTTPS is unavailable",
            "A TLS connection with a verifiable certificate could not be established for this host.",
            "Enable HTTPS with a trusted, current certificate.",
            25,
        )
    elif not ssl_details["valid"]:
        add_finding(
            "high",
            "TLS certificate validation failed",
            str(ssl_details.get("error") or "The HTTPS certificate could not be verified."),
            "Install a trusted certificate whose name and validity period match the website.",
            30,
        )
    elif (
        isinstance(ssl_details.get("days_remaining"), int)
        and ssl_details["days_remaining"] <= 30
    ):
        add_finding(
            "medium",
            "TLS certificate expires soon",
            f"The verified TLS certificate has {ssl_details['days_remaining']} day(s) remaining.",
            "Renew the TLS certificate before it expires.",
            10,
        )

    if initial_target.scheme == "http" and response_target.scheme != "https":
        add_finding(
            "medium",
            "HTTP does not redirect to HTTPS",
            "The requested HTTP URL did not safely redirect to an HTTPS URL.",
            "Redirect HTTP requests to HTTPS and enable HSTS.",
            10,
        )

    if response:
        for name, (_, points) in _SECURITY_HEADERS.items():
            header_result = security_headers[name]
            if not header_result["present"] and header_result["applicable"]:
                report_only = header_result["report_only"] is True
                issue = (
                    "Content-Security-Policy is report-only"
                    if report_only
                    else f"Missing {name}"
                )
                observed = (
                    "Content-Security-Policy-Report-Only: "
                    f"{header_result.get('report_only_value') or 'present'} "
                    "(report-only policies are not enforced)."
                    if report_only
                    else "Not present in the original HTTP response headers."
                )
                add_finding(
                    "medium" if points >= 5 else "low",
                    issue,
                    str(header_result["explanation"]),
                    f"Configure the {name} response header where appropriate.",
                    points,
                    header_name=name,
                    observed=observed,
                )

    if blocked_redirect:
        add_finding(
            "high",
            "Unsafe redirect blocked",
            f"Redirect to {blocked_redirect['url']} was not followed: {blocked_redirect['reason']}",
            "Review the redirect destination and use a public HTTPS destination.",
            30,
        )

    risk_score = min(risk_score, 100)
    risk_level = "High" if risk_score >= 60 else "Medium" if risk_score >= 30 else "Low"
    response_time = round(time.monotonic() - started_at, 3)

    return {
        "url": initial_target.url,
        "final_url": final_url,
        "status": "Online" if response else "TLS validation failed",
        "status_code": status_code,
        "http_method": response.get("method") if response else None,
        "security_response_headers": security_response_headers,
        "security_response_headers_complete": response is not None,
        "hostname": response_target.hostname,
        "ip_address": ip_address,
        "response_time": response_time,
        "https_available": https_available,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "ssl": ssl_details,
        "security_headers": security_headers,
        "server": server_info,
        "redirects": redirects,
        "redirect_blocked": blocked_redirect,
        "https_redirect": {
            "enabled": initial_target.scheme == "http" and response_target.scheme == "https",
            "final_url": response_target.url,
        },
        "security_analysis": {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "findings": findings,
            "recommendations": list(dict.fromkeys(recommendations)),
        },
    }
