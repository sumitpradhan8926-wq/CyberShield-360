def detect_spoofing(
    headers: dict,
    sender_analysis: dict,
    authentication: dict
) -> list:

    indicators = []

    # 1. SPF failure
    if authentication.get("spf") == "fail":
        indicators.append(
            "SPF authentication failed"
        )

    # 2. DKIM failure
    if authentication.get("dkim") == "fail":
        indicators.append(
            "DKIM authentication failed"
        )

    # 3. DMARC failure
    if authentication.get("dmarc") == "fail":
        indicators.append(
            "DMARC authentication failed"
        )

    # 4. Sender analysis indicators
    indicators.extend(
        sender_analysis.get("indicators", [])
    )

    # 5. Missing authentication
    if (
        authentication.get("spf") == "none"
        and authentication.get("dkim") == "none"
        and authentication.get("dmarc") == "none"
    ):
        indicators.append(
            "No SPF, DKIM or DMARC authentication result found"
        )

    return indicators