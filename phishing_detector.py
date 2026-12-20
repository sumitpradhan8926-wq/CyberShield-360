from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit


_SUSPICIOUS_KEYWORDS = (
    "account",
    "bank",
    "confirm",
    "login",
    "password",
    "secure",
    "signin",
    "update",
    "verification",
    "verify",
)
_URL_SHORTENING_DOMAINS = (
    "bit.ly",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "lnkd.in",
    "ow.ly",
    "rb.gy",
    "rebrand.ly",
    "shorturl.at",
    "t.co",
    "tiny.cc",
    "tinyurl.com",
)
_HOST_LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def analyze_url(url: str) -> dict[str, object]:
    """Assess URL syntax and common phishing indicators without opening it."""
    candidate = url.strip()
    if not candidate:
        raise ValueError("URL must not be empty.")
    if len(candidate) > 2048:
        raise ValueError("URL must be 2048 characters or fewer.")
    if any(character.isspace() for character in candidate):
        raise ValueError("URL must not contain unescaped whitespace.")
    if re.match(r"^https?:/(?!/)", candidate, flags=re.IGNORECASE):
        raise ValueError("URL scheme must be followed by '://'.")

    normalized_url = candidate if "://" in candidate else f"http://{candidate}"
    try:
        parsed = urlsplit(normalized_url)
        hostname = parsed.hostname
        parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("URL scheme must be http or https.")
    if not parsed.netloc or not hostname:
        raise ValueError("URL must include a valid host.")

    hostname = hostname.rstrip(".").lower()
    if not hostname:
        raise ValueError("URL must include a valid host.")

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
        host_labels: list[str] = []
    except ValueError:
        is_ip_address = False
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("URL host is not a valid domain name.") from exc

        if len(ascii_hostname) > 253:
            raise ValueError("URL host is too long.")
        host_labels = ascii_hostname.split(".")
        if any(not _HOST_LABEL_PATTERN.fullmatch(label) for label in host_labels):
            raise ValueError("URL host is not a valid domain name.")
        if len(host_labels) == 1 and ascii_hostname != "localhost":
            raise ValueError(
                "URL host must be a fully qualified domain name, an IP address, or localhost."
            )
        if len(host_labels) > 1 and all(label.isdigit() for label in host_labels):
            raise ValueError("URL contains an invalid IP address.")

    indicators: list[dict[str, str]] = []
    score = 0

    def add_indicator(name: str, reason: str, points: int) -> None:
        nonlocal score
        indicators.append({"type": name, "reason": reason})
        score += points

    if parsed.scheme.lower() != "https":
        add_indicator(
            "https_absent",
            "The URL does not use HTTPS; its connection would not be protected by HTTPS.",
            15,
        )

    if is_ip_address:
        add_indicator(
            "ip_address",
            "The URL uses an IP address instead of a named domain.",
            30,
        )

    if "@" in candidate:
        add_indicator(
            "at_symbol",
            "The URL contains '@', which can obscure the actual destination in user-info syntax.",
            25,
        )

    if not is_ip_address and any(
        hostname == domain or hostname.endswith(f".{domain}")
        for domain in _URL_SHORTENING_DOMAINS
    ):
        add_indicator(
            "url_shortener",
            "The host belongs to a commonly used URL-shortening service, so the final destination is not visible here.",
            20,
        )

    lowered_url = candidate.lower()
    matched_keywords = [
        keyword for keyword in _SUSPICIOUS_KEYWORDS if keyword in lowered_url
    ]
    if matched_keywords:
        add_indicator(
            "suspicious_keywords",
            "The URL contains phishing-associated keyword(s): "
            + ", ".join(matched_keywords)
            + ".",
            min(5 * len(matched_keywords), 20),
        )

    if not is_ip_address:
        subdomain_labels = host_labels[:-2] if len(host_labels) > 2 else []
        matching_subdomains = [
            label
            for label in subdomain_labels
            if any(keyword in label for keyword in _SUSPICIOUS_KEYWORDS)
        ]
        subdomain_reasons = []
        if matching_subdomains:
            subdomain_reasons.append(
                "subdomain label(s) "
                + ", ".join(matching_subdomains)
                + " contain phishing-associated terms"
            )
        if len(host_labels) > 3:
            subdomain_reasons.append(
                f"the host has {len(host_labels)} labels, an unusually deep subdomain structure"
            )
        if subdomain_reasons:
            add_indicator(
                "suspicious_subdomain",
                "The host has suspicious subdomain characteristics: "
                + "; ".join(subdomain_reasons)
                + ".",
                20 if matching_subdomains else 15,
            )

    score = min(score, 100)
    if score >= 50:
        risk_level = "High Risk"
    elif score >= 20:
        risk_level = "Suspicious"
    else:
        risk_level = "Safe"

    warnings = [indicator["reason"] for indicator in indicators]
    return {
        "url": candidate,
        "normalized_url": normalized_url,
        "risk_score": score,
        "risk_level": risk_level,
        "indicators": indicators,
        "warnings": warnings,
        "message": (
            "Heuristic URL-pattern analysis only; the destination was not visited "
            "and its content or reputation was not verified."
        ),
    }


if __name__ == "__main__":
    result = analyze_url(input("Enter URL: "))
    print("\n========== URL SECURITY REPORT ==========")
    print("URL:", result["url"])
    print("Risk Score:", result["risk_score"], "/ 100")
    print("Risk Level:", result["risk_level"])
    print("\nReasons:")
    if result["warnings"]:
        for warning in result["warnings"]:
            print("-", warning)
    else:
        print("- No configured URL-pattern indicators were detected.")
    print(result["message"])
