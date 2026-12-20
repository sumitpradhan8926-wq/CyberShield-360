from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from email import policy
from email.parser import Parser
from email.utils import getaddresses
from typing import Any

EMAIL_HEADER_MAX_LENGTH = 20_000
EMAIL_HEADER_RATE_LIMIT = 20
EMAIL_HEADER_RATE_WINDOW_SECONDS = 60

_FIELD_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_AUTH_METHOD = re.compile(r"^(spf|dkim|dmarc)\s*=\s*([A-Za-z][A-Za-z0-9_-]*)", re.IGNORECASE)
_AUTH_METHOD_NAME = re.compile(r"^(spf|dkim|dmarc)\s*=", re.IGNORECASE)
_IPV4_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z:.])"
)
_IP_CANDIDATE = re.compile(r"(?<![0-9A-Fa-f:.])[0-9A-Fa-f:.]{2,45}(?![0-9A-Fa-f:.])")
_KNOWN_AUTH_RESULTS = {
    "pass",
    "fail",
    "none",
    "softfail",
    "neutral",
    "temperror",
    "permerror",
    "policy",
}
_SUSPICIOUS_DISPLAY_NAMES = (
    "amazon",
    "apple",
    "bank",
    "facebook",
    "google",
    "microsoft",
    "paypal",
    "security",
)

_request_lock = threading.Lock()
_user_requests: dict[int, deque[float]] = defaultdict(deque)


class InvalidEmailHeader(ValueError):
    pass


class EmailHeaderRateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__("Too many email header analyses. Please try again later.")


def _normalize_header_text(raw_header: str) -> str:
    normalized = raw_header.lstrip("\ufeff")
    normalized = normalized.strip("\r\n")
    normalized = normalized.replace("\r\n", "\n")
    return normalized


def enforce_email_header_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - EMAIL_HEADER_RATE_WINDOW_SECONDS
    with _request_lock:
        requests = _user_requests[user_id]
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= EMAIL_HEADER_RATE_LIMIT:
            retry_after = max(
                1,
                int(requests[0] + EMAIL_HEADER_RATE_WINDOW_SECONDS - now + 0.999),
            )
            raise EmailHeaderRateLimitExceeded(retry_after)
        requests.append(now)


def _validate_header_text(raw_header: str) -> list[str]:
    if not isinstance(raw_header, str) or not raw_header.strip():
        raise InvalidEmailHeader("Email header must not be empty.")
    raw_header = _normalize_header_text(raw_header)
    if len(raw_header) > EMAIL_HEADER_MAX_LENGTH:
        raise InvalidEmailHeader(
            f"Email header must be {EMAIL_HEADER_MAX_LENGTH} characters or fewer."
        )
    if "\x00" in raw_header or re.search(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", raw_header):
        raise InvalidEmailHeader("Email header contains unsupported control characters.")
    if re.search(r"\r(?!\n)", raw_header):
        raise InvalidEmailHeader("Email header contains an invalid line ending.")

    lines = raw_header.split("\n")
    while lines and not lines[-1]:
        lines.pop()
    if not lines:
        raise InvalidEmailHeader("Email header must contain at least one field.")

    first_blank = next((index for index, line in enumerate(lines) if not line), None)
    if first_blank is not None:
        if any(line for line in lines[first_blank + 1 :]):
            raise InvalidEmailHeader("Only email header fields are accepted; message body content is not allowed.")
        lines = lines[:first_blank]

    if not lines:
        raise InvalidEmailHeader("Email header must contain at least one field.")

    previous_field = False
    for line_number, line in enumerate(lines, start=1):
        if len(line) > 998:
            raise InvalidEmailHeader("Email header contains a line longer than 998 characters.")
        if line.startswith((" ", "\t")):
            if not previous_field:
                raise InvalidEmailHeader("A folded header line must follow a header field.")
            continue
        name, separator, _ = line.partition(":")
        if not separator or not _FIELD_NAME.fullmatch(name):
            raise InvalidEmailHeader(
                f"Email header contains a malformed field at line {line_number}."
            )
        previous_field = True

    return lines


def _parse_headers(raw_header: str):
    lines = _validate_header_text(raw_header)
    message = Parser(policy=policy.default).parsestr(
        "\n".join(lines) + "\n\n",
        headersonly=True,
    )
    if message.defects:
        raise InvalidEmailHeader("Email header could not be parsed cleanly.")
    return message


def _header_values(message: Any, name: str) -> list[str]:
    return [str(value) for value in message.get_all(name, []) if value is not None]


def _normalize_authserv_id(authserv_id: str) -> str:
    return authserv_id.strip().rstrip(".").lower()


def _extract_auth_results(value: str) -> tuple[str | None, dict[str, list[str]], set[str]]:
    claims: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    authserv_id, separator, result_text = value.partition(";")
    if not separator or not authserv_id.strip():
        malformed = set()
        for segment in value.split(";"):
            method_match = _AUTH_METHOD_NAME.match(segment.strip())
            if method_match:
                malformed.add(method_match.group(1).lower())
        return None, claims, malformed

    malformed: set[str] = set()
    for segment in result_text.split(";"):
        method_mention = _AUTH_METHOD_NAME.match(segment.strip())
        if not method_mention:
            continue
        method = method_mention.group(1).lower()
        result_match = _AUTH_METHOD.match(segment.strip())
        if result_match is None:
            malformed.add(method)
            continue
        claims[method].append(result_match.group(2).lower())
    return _normalize_authserv_id(authserv_id), claims, malformed


def _authentication_analysis(
    message: Any,
    trusted_authserv_ids: list[str] | tuple[str, ...] | set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    trusted_ids = {
        _normalize_authserv_id(value)
        for value in trusted_authserv_ids
        if isinstance(value, str) and value.strip()
    }
    values = _header_values(message, "Authentication-Results")
    reports = [_extract_auth_results(value) for value in values]
    trusted_reports = [report for report in reports if report[0] in trusted_ids]
    untrusted_reports = [report for report in reports if report[0] not in trusted_ids]
    authentication: dict[str, Any] = {
        "independent_verification": "NOT VERIFIED",
        "dkim_limit": (
            "DKIM cryptographic verification requires the message body and signature "
            "evidence; this header-only analyzer does not perform it."
        ),
    }
    findings: list[dict[str, Any]] = []

    if untrusted_reports:
        findings.append(
            {
                "code": "untrusted_authentication_results",
                "severity": "info",
                "title": "Untrusted authentication report",
                "explanation": (
                    "At least one Authentication-Results field is not from a configured "
                    "trusted authserv-id; its claims are shown as not verified."
                ),
            }
        )

    for method in ("spf", "dkim", "dmarc"):
        trusted_claims: list[tuple[str, str]] = []
        trusted_malformed = False
        untrusted_claims: list[tuple[str | None, str]] = []
        untrusted_malformed = False

        for authserv_id, claims, malformed in trusted_reports:
            if method in malformed:
                trusted_malformed = True
            trusted_claims.extend((authserv_id or "", result) for result in claims[method])
        for authserv_id, claims, malformed in untrusted_reports:
            if authserv_id is None and method in malformed:
                trusted_malformed = True
            elif method in malformed:
                untrusted_malformed = True
            untrusted_claims.extend((authserv_id, result) for result in claims[method])

        report: dict[str, Any] = {
            "status": "NONE",
            "reported_result": None,
            "authserv_id": None,
            "explanation": "No Authentication-Results evidence was provided for this mechanism.",
        }
        if trusted_malformed:
            report.update(
                status="INVALID",
                explanation="A trusted Authentication-Results field contains a malformed result.",
            )
        elif trusted_claims:
            distinct_claims = {result for _, result in trusted_claims}
            authserv_ids = sorted({authserv_id for authserv_id, _ in trusted_claims})
            if len(distinct_claims) != 1 or any(result not in _KNOWN_AUTH_RESULTS for result in distinct_claims):
                report.update(
                    status="INVALID",
                    reported_result=", ".join(sorted(distinct_claims)),
                    authserv_id=", ".join(authserv_ids),
                    explanation="Trusted Authentication-Results fields contain invalid or conflicting results.",
                )
            else:
                reported_result = next(iter(distinct_claims))
                status = {
                    "pass": "PASS",
                    "fail": "FAIL",
                    "none": "NONE",
                }.get(reported_result, "NOT VERIFIED")
                report.update(
                    status=status,
                    reported_result=reported_result,
                    authserv_id=", ".join(authserv_ids),
                    explanation=(
                        f"Configured trusted authserv-id reported {reported_result}; "
                        "the result was not independently verified."
                    ),
                )
        elif untrusted_claims or untrusted_malformed:
            reported_results = sorted({result for _, result in untrusted_claims})
            report.update(
                status="NOT VERIFIED",
                reported_result=", ".join(reported_results) or None,
                authserv_id=", ".join(
                    sorted({authserv_id for authserv_id, _ in untrusted_claims if authserv_id})
                )
                or None,
                explanation=(
                    "Authentication-Results claims are present, but none came from a "
                    "configured trusted authserv-id."
                ),
            )

        authentication[method] = report
        if report["status"] == "FAIL":
            findings.append(
                {
                    "code": f"{method}_reported_fail",
                    "severity": "high",
                    "title": f"{method.upper()} reported failure",
                    "explanation": (
                        f"A configured trusted authserv-id reported {method.upper()} failure. "
                        "This is a receiver-reported result, not an independent verification."
                    ),
                }
            )
        elif report["status"] == "INVALID":
            findings.append(
                {
                    "code": f"{method}_result_invalid",
                    "severity": "medium",
                    "title": f"{method.upper()} result is invalid",
                    "explanation": report["explanation"],
                }
            )

    return authentication, findings


def _normalize_domain(domain: str | None) -> str | None:
    if not domain:
        return None
    try:
        normalized = domain.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = normalized.split(".")
    if (
        len(normalized) > 253
        or not labels
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels
        )
    ):
        return None
    return normalized


def _address_records(values: list[str]) -> list[dict[str, str | None]]:
    records: list[dict[str, str | None]] = []
    for display_name, address in getaddresses(values):
        if not address:
            continue
        local_part, separator, domain_part = address.rpartition("@")
        domain = _normalize_domain(domain_part) if separator and local_part else None
        records.append(
            {
                "name": display_name or None,
                "email": address,
                "domain": domain,
            }
        )
    return records


def _classify_ip(value: str) -> dict[str, Any] | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None

    documentation_networks = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    )
    if any(
        address.version == network.version and address in network
        for network in documentation_networks
    ):
        classification = "Reserved"
    elif address.is_loopback:
        classification = "Loopback"
    elif address.is_link_local:
        classification = "Link-local"
    elif address.is_multicast:
        classification = "Multicast"
    elif address.is_unspecified:
        classification = "Reserved"
    elif address.is_private:
        classification = "Private"
    elif address.is_reserved or not address.is_global:
        classification = "Reserved"
    else:
        classification = "Public"

    return {
        "address": str(address),
        "version": address.version,
        "classification": classification,
    }


def _received_ip_candidates(value: str) -> list[dict[str, Any]]:
    candidates: list[str] = []
    for bracketed in re.findall(r"\[([^\]]+)\]", value):
        candidate = bracketed.strip()
        if candidate.lower().startswith("ipv6:"):
            candidate = candidate[5:]
        candidates.append(candidate)

    candidates.extend(_IPV4_CANDIDATE.findall(value))
    for candidate in _IP_CANDIDATE.findall(value):
        if ":" not in candidate:
            continue
        if "::" not in candidate and candidate.count(":") < 7:
            continue
        candidates.append(candidate)

    unique: dict[str, dict[str, Any]] = {}
    for candidate in candidates:
        classified = _classify_ip(candidate)
        if classified:
            unique[classified["address"]] = classified
    return list(unique.values())


def analyze_email_header(
    raw_header: str,
    trusted_authserv_ids: list[str] | tuple[str, ...] | set[str] = (),
) -> dict[str, Any]:
    message = _parse_headers(raw_header)
    field_names = ("From", "To", "Subject", "Reply-To", "Return-Path", "Message-ID")
    header_analysis: dict[str, Any] = {
        name.lower().replace("-", "_"): _header_values(message, name)
        for name in field_names
    }
    received_values = _header_values(message, "Received")
    header_analysis["received"] = received_values

    findings: list[dict[str, Any]] = []
    score = 0

    def add_finding(
        code: str,
        severity: str,
        title: str,
        explanation: str,
        points: int = 0,
    ) -> None:
        nonlocal score
        if any(finding["code"] == code for finding in findings):
            return
        findings.append(
            {
                "code": code,
                "severity": severity,
                "title": title,
                "explanation": explanation,
            }
        )
        score = min(100, score + points)

    for name in ("from", "subject", "message_id", "return_path"):
        values = header_analysis[name]
        if len(values) > 1:
            add_finding(
                f"duplicate_{name}",
                "medium",
                f"Multiple {name.replace('_', ' ').title()} fields",
                f"The header contains {len(values)} {name.replace('_', ' ')} fields; "
                "duplicate values can be ambiguous and should be reviewed.",
                15,
            )

    sender_records = _address_records(header_analysis["from"])
    reply_records = _address_records(header_analysis["reply_to"])
    return_path_records = _address_records(header_analysis["return_path"])
    sender = sender_records[0] if sender_records else {"name": None, "email": None, "domain": None}

    if header_analysis["from"] and not sender_records:
        add_finding(
            "sender_address_invalid",
            "medium",
            "Sender address could not be parsed",
            "The From field is present but does not contain a parseable email address.",
            15,
        )

    sender_analysis = {
        "sender": sender,
        "senders": sender_records,
        "reply_to": reply_records,
        "return_path": return_path_records,
    }

    sender_domains = {record["domain"] for record in sender_records if record["domain"]}
    reply_domains = {record["domain"] for record in reply_records if record["domain"]}
    return_path_domains = {record["domain"] for record in return_path_records if record["domain"]}

    if sender_domains and reply_domains and not sender_domains.intersection(reply_domains):
        add_finding(
            "reply_to_domain_mismatch",
            "medium",
            "Reply-To domain differs from From domain",
            "The parsed Reply-To and From addresses use different domains. This can be legitimate, "
            "but the destination should be verified before replying.",
            20,
        )
    if sender_domains and return_path_domains and not sender_domains.intersection(return_path_domains):
        add_finding(
            "return_path_domain_mismatch",
            "low",
            "Return-Path domain differs from From domain",
            "The parsed Return-Path and From addresses use different domains. Mailing services can "
            "cause this legitimately; treat it as an indicator, not proof of spoofing.",
            10,
        )

    display_name = sender.get("name")
    sender_domain = sender.get("domain")
    if display_name and sender_domain:
        matching_brand = next(
            (
                brand
                for brand in _SUSPICIOUS_DISPLAY_NAMES
                if brand in display_name.casefold()
            ),
            None,
        )
        if matching_brand and matching_brand not in sender_domain.casefold():
            add_finding(
                "display_name_domain_mismatch",
                "medium",
                "Display name may impersonate a known organization",
                "The display name contains a commonly impersonated organization name, but the "
                "sender domain does not contain that name. This heuristic can produce false positives.",
                20,
            )

    authentication, auth_findings = _authentication_analysis(
        message,
        trusted_authserv_ids,
    )
    for finding in auth_findings:
        add_finding(
            finding["code"],
            finding["severity"],
            finding["title"],
            finding["explanation"],
            20 if finding["severity"] == "high" else 10 if finding["severity"] == "medium" else 0,
        )

    received_hops: list[dict[str, Any]] = []
    observed_ips: dict[str, dict[str, Any]] = {}
    for index, value in enumerate(received_values, start=1):
        hop_ips = _received_ip_candidates(value)
        for address in hop_ips:
            observed_ips[address["address"]] = address
        received_hops.append(
            {
                "hop_index": index,
                "header": value,
                "observed_ips": hop_ips,
            }
        )

    if not received_values:
        add_finding(
            "received_headers_missing",
            "info",
            "No Received fields found",
            "The header has no Received fields to analyze; no sender IP can be inferred from them.",
        )

    if not findings:
        add_finding(
            "no_suspicious_indicators",
            "info",
            "No suspicious indicators detected",
            "These header-only checks found no listed indicators. This is not proof that the email is authentic or safe.",
        )

    score = min(100, score)
    risk_level = "LOW" if score < 30 else "MEDIUM" if score < 60 else "HIGH"
    if risk_level == "HIGH":
        recommendations = [
            "Do not rely on the display name or links in the message; verify the sender through a known, independent channel.",
            "Review authentication results from a trusted receiving system before acting.",
        ]
    elif risk_level == "MEDIUM":
        recommendations = [
            "Review the findings and independently verify mismatched sender details before replying or acting.",
            "Treat untrusted authentication reports as unverified, not as pass or fail.",
        ]
    else:
        recommendations = [
            "No listed high-risk indicators were found, but this header-only result does not establish that the email is safe.",
            "Verify unexpected requests through a known, independent channel.",
        ]

    return {
        "header_analysis": header_analysis,
        "sender_analysis": sender_analysis,
        "authentication": authentication,
        "ip_analysis": {
            "received_hops": received_hops,
            "observed_ips": list(observed_ips.values()),
            "sender_ip_candidates": [
                address for address in observed_ips.values() if address["classification"] == "Public"
            ],
            "trust_boundary": (
                "Received fields can be forged before a trusted receiving system adds its own hop. "
                "The observed IPs and candidate sender IPs are not independently attributable."
            ),
        },
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations,
        "summary": (
            "This is a header-only heuristic assessment, not proof of authenticity or safety. "
            "SPF, DKIM, and DMARC values are receiver-reported evidence only."
        ),
    }
