def calculate_risk_score(
    authentication: dict,
    spoofing_indicators: list
) -> dict:
    """
    Calculate email risk score.
    """

    score = 0

    # Authentication failures
    if authentication.get("spf") == "fail":
        score += 20

    if authentication.get("dkim") == "fail":
        score += 20

    if authentication.get("dmarc") == "fail":
        score += 25

    # Spoofing indicators
    for indicator in spoofing_indicators:

        if "Reply-To domain differs" in indicator:
            score += 15

        elif "Return-Path domain differs" in indicator:
            score += 10

        elif "Possible impersonation" in indicator:
            score += 15

        elif "No SPF" in indicator:
            score += 10

    # Prevent score from exceeding 100
    score = min(score, 100)

    # Risk classification
    if score <= 20:
        risk_level = "LOW"

    elif score <= 40:
        risk_level = "MEDIUM"

    elif score <= 70:
        risk_level = "HIGH"

    else:
        risk_level = "CRITICAL"

    suspicious = score >= 41

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "suspicious": suspicious
    }