from __future__ import annotations

import math
import re
import string
import threading
import time
from collections import defaultdict, deque
from typing import Any

PASSWORD_MAX_LENGTH = 1024
PASSWORD_RATE_LIMIT = 10
PASSWORD_RATE_WINDOW_SECONDS = 60

COMMON_PASSWORDS = {
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "abc123",
    "admin",
    "admin123",
    "iloveyou",
    "letmein",
    "login",
    "monkey",
    "passw0rd",
    "password",
    "password1",
    "password123",
    "qwerty",
    "qwerty123",
    "secret",
    "sunshine",
    "welcome",
    "welcome123",
}
_PREDICTABLE_SUBSTRINGS = (
    "password",
    "admin",
    "qwerty",
    "asdf",
    "zxcv",
    "letmein",
    "welcome",
    "iloveyou",
    "abc",
    "123",
)
_ASCII_SYMBOLS_AND_SPACE = string.punctuation + " "
_request_lock = threading.Lock()
_user_requests: dict[int, deque[float]] = defaultdict(deque)


class InvalidPasswordInput(ValueError):
    pass


class PasswordRateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__("Too many password analyses. Please try again later.")


def enforce_password_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - PASSWORD_RATE_WINDOW_SECONDS
    with _request_lock:
        requests = _user_requests[user_id]
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= PASSWORD_RATE_LIMIT:
            retry_after = max(
                1,
                int(requests[0] + PASSWORD_RATE_WINDOW_SECONDS - now + 0.999),
            )
            raise PasswordRateLimitExceeded(retry_after)
        requests.append(now)


def _contains_sequence(value: str) -> bool:
    folded = value.casefold()
    if any(pattern in folded for pattern in _PREDICTABLE_SUBSTRINGS):
        return True

    ascii_alphanumeric = "".join(
        character.lower() if character.isascii() and character.isalnum() else "\0"
        for character in value
    )
    run_length = 1
    direction = 0
    for previous, current in zip(ascii_alphanumeric, ascii_alphanumeric[1:]):
        difference = ord(current) - ord(previous) if previous != "\0" and current != "\0" else 0
        if difference in (-1, 1) and difference == direction:
            run_length += 1
        elif difference in (-1, 1):
            run_length = 2
            direction = difference
        else:
            run_length = 1
            direction = 0
        if run_length >= 4:
            return True
    return False


def _estimate_entropy(password: str) -> dict[str, Any]:
    has_ascii_lower = any("a" <= character <= "z" for character in password)
    has_ascii_upper = any("A" <= character <= "Z" for character in password)
    has_ascii_digit = any("0" <= character <= "9" for character in password)
    has_ascii_symbol = any(
        character in _ASCII_SYMBOLS_AND_SPACE for character in password
    )
    unicode_characters = {character for character in password if not character.isascii()}
    pool_size = (
        (26 if has_ascii_lower else 0)
        + (26 if has_ascii_upper else 0)
        + (10 if has_ascii_digit else 0)
        + (len(_ASCII_SYMBOLS_AND_SPACE) if has_ascii_symbol else 0)
        + len(unicode_characters)
    )
    theoretical_bits = len(password) * math.log2(max(pool_size, 1))
    return {
        "theoretical_bits": round(theoretical_bits, 1),
        "character_pool_size_assumption": pool_size,
        "assumptions": (
            "The estimate assumes each code point is independently and uniformly chosen "
            "from the detected ASCII pools (26 lowercase, 26 uppercase, 10 digits, and "
            "printable punctuation/space); the Unicode pool is approximated by the number "
            "of distinct non-ASCII code points present. This is a theoretical upper-bound "
            "estimate, not measured entropy, and does not model dictionaries, human choices, "
            "or correlations between characters."
        ),
    }


def analyze_password(password: str) -> dict[str, Any]:
    if not isinstance(password, str):
        raise InvalidPasswordInput("Password must be a string.")
    if not password:
        raise InvalidPasswordInput("Password must not be empty.")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise InvalidPasswordInput(
            f"Password must be {PASSWORD_MAX_LENGTH} characters or fewer."
        )

    length = len(password)
    folded = password.casefold()
    has_lower = any(character.islower() for character in password)
    has_upper = any(character.isupper() for character in password)
    has_digit = any(character.isdigit() for character in password)
    has_symbol = any(not character.isalnum() for character in password)
    is_common = folded in COMMON_PASSWORDS
    has_sequence = _contains_sequence(password)
    repeated_character = bool(re.search(r"(.)\1{3,}", password, flags=re.DOTALL))
    repeated_block = bool(re.fullmatch(r"(.{1,4})\1{2,}", password, flags=re.DOTALL))
    entropy = _estimate_entropy(password)

    score = min(100, round(entropy["theoretical_bits"] * 1.5))
    if length < 8:
        score -= 40
    elif length < 12:
        score -= 20
    elif length < 16:
        score -= 8
    if is_common:
        score = min(score - 60, 5)
    if has_sequence:
        score = min(score - 25, 35)
    if repeated_character:
        score = min(score - 25, 10)
    elif repeated_block:
        score = min(score - 20, 20)
    score = max(0, min(100, score))

    strength = "strong" if score >= 70 else "medium" if score >= 40 else "weak"
    findings: list[dict[str, str]] = []
    recommendations: list[str] = []

    def add_finding(code: str, severity: str, title: str, explanation: str) -> None:
        findings.append(
            {
                "code": code,
                "severity": severity,
                "title": title,
                "explanation": explanation,
            }
        )

    if length < 12:
        add_finding(
            "short_length",
            "medium",
            "Short password",
            "Longer passwords or passphrases generally resist guessing better.",
        )
        recommendations.append("Use a longer, unique passphrase or password.")
    if is_common:
        add_finding(
            "common_password",
            "high",
            "Common password detected",
            "This exact value appears in the analyzer's small local common-password blocklist.",
        )
        recommendations.append("Avoid common passwords and predictable variations.")
    if has_sequence:
        add_finding(
            "predictable_sequence",
            "medium",
            "Predictable sequence detected",
            "The password contains a known sequence or a run of consecutive letters or digits.",
        )
        recommendations.append("Avoid keyboard patterns, sequences, and repeated patterns.")
    if repeated_character or repeated_block:
        add_finding(
            "repeated_pattern",
            "medium",
            "Repeated pattern detected",
            "Repeated characters or short repeated blocks are easier to guess than their length suggests.",
        )
        if "Avoid keyboard patterns, sequences, and repeated patterns." not in recommendations:
            recommendations.append("Avoid keyboard patterns, sequences, and repeated patterns.")

    checks = [
        {"label": "Length", "passed": length >= 12},
        {"label": "Lowercase", "passed": has_lower},
        {"label": "Uppercase", "passed": has_upper},
        {"label": "Number", "passed": has_digit},
        {"label": "Symbol or spacing", "passed": has_symbol},
    ]
    for check in checks[1:]:
        if not check["passed"]:
            recommendations.append(f"Consider adding {check['label'].lower()} characters.")

    if not findings:
        add_finding(
            "no_listed_weaknesses",
            "info",
            "No listed weakness patterns detected",
            "The local checks found no listed weakness patterns; this does not prove that the password is safe or unguessable.",
        )
    if not recommendations:
        recommendations.append(
            "Use a unique password, store it in a password manager, and enable MFA where available."
        )

    return {
        "password_length": length,
        "score": score,
        "strength": strength,
        "has_lowercase": has_lower,
        "has_uppercase": has_upper,
        "has_number": has_digit,
        "has_symbol": has_symbol,
        "entropy_estimate": entropy,
        "findings": findings,
        "recommendations": recommendations,
        "summary": (
            "This score is a local heuristic estimate, not a guarantee or a definitive "
            "measurement of password strength."
        ),
    }
