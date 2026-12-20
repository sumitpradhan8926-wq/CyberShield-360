from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

QR_CONTENT_MAX_LENGTH = 10_000
QR_RATE_LIMIT = 20
QR_RATE_WINDOW_SECONDS = 60

_SCHEME_PATTERN = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
_EMBEDDED_DANGEROUS_SCHEME_PATTERN = re.compile(
    r"\b(about|blob|chrome(?:-extension)?|data|file|filesystem|intent|javascript|vbscript):",
    re.IGNORECASE,
)
_HTTP_URL_PATTERN = re.compile(r"https?://[^\s<>]+", re.IGNORECASE)
_HOST_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SUSPICIOUS_KEYWORDS = (
    "account",
    "bank",
    "confirm",
    "login",
    "password",
    "payment",
    "secure",
    "signin",
    "update",
    "verify",
    "wallet",
)
_URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "cutt.ly",
        "is.gd",
        "shorturl.at",
        "t.co",
        "tinyurl.com",
    }
)
_DANGEROUS_SCHEMES = frozenset(
    {
        "about",
        "blob",
        "chrome",
        "chrome-extension",
        "data",
        "file",
        "filesystem",
        "intent",
        "javascript",
        "vbscript",
    }
)
_requests_lock = threading.Lock()
_user_requests: dict[int, deque[float]] = defaultdict(deque)


class InvalidQRContent(ValueError):
    pass


class QRRateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__("Too many QR analyses. Please try again later.")


def enforce_qr_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - QR_RATE_WINDOW_SECONDS
    with _requests_lock:
        requests = _user_requests[user_id]
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= QR_RATE_LIMIT:
            retry_after = max(1, int(requests[0] + QR_RATE_WINDOW_SECONDS - now + 0.999))
            raise QRRateLimitExceeded(retry_after)
        requests.append(now)


def _valid_hostname(hostname: str) -> tuple[bool, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    try:
        return True, ipaddress.ip_address(hostname)
    except ValueError:
        pass

    candidate = hostname.rstrip(".")
    try:
        ascii_hostname = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False, None
    labels = ascii_hostname.split(".")
    if (
        not ascii_hostname
        or len(ascii_hostname) > 253
        or any(not _HOST_LABEL_PATTERN.fullmatch(label) for label in labels)
        or all(re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", label) for label in labels)
    ):
        return False, None
    return True, None


def analyze_qr_content(content: str) -> dict[str, object]:
    if not isinstance(content, str) or not content.strip():
        raise InvalidQRContent("Decoded QR content must not be empty.")
    if len(content) > QR_CONTENT_MAX_LENGTH:
        raise InvalidQRContent(
            f"Decoded QR content must be {QR_CONTENT_MAX_LENGTH} characters or fewer."
        )
    if any((ord(character) < 32 and character not in "\t\n\r") or ord(character) == 127 for character in content):
        raise InvalidQRContent("Decoded QR content contains unsupported control characters.")

    value = content.strip()
    findings: list[dict[str, str]] = []
    score = 0
    seen_codes: set[str] = set()

    def add_finding(
        code: str,
        title: str,
        reason: str,
        severity: str,
        points: int,
    ) -> None:
        nonlocal score
        if code in seen_codes:
            return
        seen_codes.add(code)
        findings.append(
            {
                "code": code,
                "title": title,
                "reason": reason,
                "severity": severity,
            }
        )
        score = min(100, score + points)

    scheme_match = _SCHEME_PATTERN.match(value) or _EMBEDDED_DANGEROUS_SCHEME_PATTERN.search(value)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    url_matches = list(_HTTP_URL_PATTERN.finditer(value))
    url_match = url_matches[0] if url_matches else None
    url_candidate = url_match.group(0).rstrip(".,;:!?)]}") if url_match else None
    is_full_url = scheme in {"http", "https"}
    content_type = "Text"
    normalized_url: str | None = None
    is_url = False
    is_upi = False

    if scheme in _DANGEROUS_SCHEMES:
        content_type = "Dangerous URI"
        add_finding(
            "dangerous_scheme",
            "Dangerous URI scheme",
            f"The `{scheme}:` scheme can trigger active content, local resources, or an application action. Do not open it.",
            "high",
            80,
        )
    elif scheme in {"http", "https"} or url_candidate:
        content_type = "Website URL" if is_full_url else "Text containing a URL"
        candidate = value if is_full_url else url_candidate or value
        try:
            parsed = urlsplit(candidate)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            parsed = None
            host = None
            port = None

        invalid_reason = None
        if (
            parsed is None
            or parsed.scheme.lower() not in {"http", "https"}
            or not parsed.netloc
            or not host
            or any(character.isspace() or ord(character) < 32 for character in candidate)
            or "\\" in candidate
        ):
            invalid_reason = "The HTTP(S) URL is malformed or has no valid host."
        else:
            hostname_valid, ip_address = _valid_hostname(host)
            if not hostname_valid:
                invalid_reason = "The URL host is not a valid IP address or hostname."

        if invalid_reason:
            content_type = "Invalid URL"
            add_finding(
                "invalid_url",
                "Invalid or malformed URL",
                invalid_reason,
                "high",
                70,
            )
        else:
            is_url = True
            has_userinfo = parsed.username is not None or parsed.password is not None
            if not has_userinfo:
                normalized_url = parsed.geturl()
            if parsed.scheme.lower() == "http":
                add_finding(
                    "insecure_http",
                    "Unencrypted HTTP URL",
                    "The URL does not use HTTPS; data sent to its destination may not be protected in transit.",
                    "medium",
                    30,
                )
            if has_userinfo:
                add_finding(
                    "url_userinfo",
                    "Credentials embedded in URL",
                    "The URL contains user information before its host, which can disguise the actual destination.",
                    "high",
                    25,
                )
            if ip_address is not None:
                add_finding(
                    "ip_address_host",
                    "URL uses an IP address",
                    "The URL points directly to an IP address instead of a named host, making its operator harder to verify.",
                    "medium",
                    25,
                )
                if not ip_address.is_global:
                    normalized_url = None
                    add_finding(
                        "non_public_ip_host",
                        "URL targets a non-public IP address",
                        "The URL host is private, reserved, or otherwise non-public.",
                        "high",
                        25,
                    )
            elif host.lower() == "localhost" or host.lower().endswith(".localhost"):
                normalized_url = None
                add_finding(
                    "local_hostname",
                    "URL uses a local hostname",
                    "The URL points to a localhost name rather than a public website.",
                    "high",
                    35,
                )

            try:
                ascii_host = host.encode("idna").decode("ascii").lower()
            except UnicodeError:
                ascii_host = host.lower()
            if ascii_host.startswith("xn--") or ".xn--" in ascii_host:
                add_finding(
                    "punycode_hostname",
                    "Internationalized hostname",
                    "The hostname contains a punycode label; inspect it carefully for lookalike characters.",
                    "medium",
                    15,
                )
            if host.lower() in _URL_SHORTENERS or any(
                host.lower().endswith(f".{shortener}") for shortener in _URL_SHORTENERS
            ):
                add_finding(
                    "url_shortener",
                    "URL shortener detected",
                    "The short URL obscures its final destination.",
                    "medium",
                    30,
                )
            if len(host.split(".")) >= 5:
                add_finding(
                    "many_subdomains",
                    "Unusually deep subdomain",
                    "The hostname has many subdomain labels, which can make the actual registered domain harder to notice.",
                    "medium",
                    15,
                )
            if port is not None and port not in {80, 443}:
                add_finding(
                    "nonstandard_port",
                    "Non-standard web port",
                    f"The URL uses port {port}, which is not the standard HTTP or HTTPS port.",
                    "medium",
                    10,
                )
    elif scheme:
        if scheme == "upi":
            content_type = "UPI Payment"
            is_upi = True
            add_finding(
                "payment_uri",
                "Payment URI",
                "This QR contains a payment request. Independently verify the payee and amount before authorizing payment.",
                "medium",
                35,
            )
        elif scheme in {"mailto", "tel", "wifi"}:
            content_type = {"mailto": "Email", "tel": "Phone Number", "wifi": "Wi-Fi Network"}[scheme]
            add_finding(
                "non_web_uri",
                "Action-oriented URI",
                f"The `{scheme}:` URI may open an email, phone, or network action and is not a verified website.",
                "low",
                15,
            )
        else:
            content_type = "Unsupported URI"
            add_finding(
                "unsupported_scheme",
                "Unsupported URI scheme",
                f"The `{scheme}:` scheme is not an HTTP(S) website and is not analyzed as a safe web destination.",
                "medium",
                45,
            )

    if len(url_matches) > 1:
        add_finding(
            "multiple_urls",
            "Multiple URLs in QR content",
            "The QR content contains more than one web address; inspect each destination individually.",
            "medium",
            20,
        )

    lower_value = value.lower()
    found_keywords = [keyword for keyword in _SUSPICIOUS_KEYWORDS if keyword in lower_value]
    if found_keywords:
        add_finding(
            "suspicious_keywords",
            "Suspicious wording",
            "The content contains account or payment-related terms: " + ", ".join(found_keywords) + ".",
            "medium",
            min(len(found_keywords) * 5, 20),
        )

    if any(shortener in lower_value for shortener in _URL_SHORTENERS) and "url_shortener" not in seen_codes:
        add_finding(
            "url_shortener_text",
            "Possible URL shortener reference",
            "The content mentions a known URL-shortening domain.",
            "medium",
            20,
        )

    if len(value) > 100:
        add_finding(
            "long_content",
            "Unusually long QR content",
            "Long content can conceal or complicate inspection of the destination or action.",
            "low",
            10,
        )

    if not findings:
        findings.append(
            {
                "code": "no_suspicious_indicators",
                "title": "No suspicious indicators detected",
                "reason": "These heuristic checks found no obvious indicators. This is not a guarantee that the content is safe.",
                "severity": "info",
            }
        )

    risk_level = "LOW" if score < 30 else "MEDIUM" if score < 60 else "HIGH"
    summary = (
        "No suspicious indicators detected by these heuristic checks; this is not a guarantee of safety."
        if score == 0
        else "Heuristic risk assessment only. Verify the content independently; no URL was visited."
    )
    return {
        "content_type": content_type,
        "content_length": len(content),
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "summary": summary,
        "is_url": is_url,
        "is_upi": is_upi,
        "normalized_url": normalized_url,
        "uri_scheme": scheme or None,
    }
