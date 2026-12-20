from email.utils import parseaddr


def extract_email_info(header_value: str | None) -> dict:
    """Extract display name, email address and domain."""

    if not header_value:
        return {
            "name": None,
            "email": None,
            "domain": None
        }

    name, email = parseaddr(header_value)

    domain = None

    if email and "@" in email:
        domain = email.rsplit("@", 1)[1].lower()

    return {
        "name": name or None,
        "email": email or None,
        "domain": domain
    }


def analyze_sender(headers: dict) -> dict:
    """Analyze sender-related email headers."""

    sender = extract_email_info(headers.get("from"))
    reply_to = extract_email_info(headers.get("reply_to"))
    return_path = extract_email_info(headers.get("return_path"))

    indicators = []

    # Check From vs Reply-To domain
    if (
        sender["domain"]
        and reply_to["domain"]
        and sender["domain"] != reply_to["domain"]
    ):
        indicators.append("Reply-To domain differs from sender domain")

    # Check From vs Return-Path domain
    if (
        sender["domain"]
        and return_path["domain"]
        and sender["domain"] != return_path["domain"]
    ):
        indicators.append("Return-Path domain differs from sender domain")

    return {
        "sender": sender,
        "reply_to": reply_to,
        "return_path": return_path,
        "indicators": indicators
    }