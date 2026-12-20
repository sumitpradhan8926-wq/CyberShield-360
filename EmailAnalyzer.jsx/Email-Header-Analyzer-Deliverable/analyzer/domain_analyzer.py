def analyze_display_name(sender: dict) -> list:
    """
    Detect possible display-name impersonation.
    """

    indicators = []

    name = sender.get("name")
    domain = sender.get("domain")

    # Nothing to analyze
    if not name or not domain:
        return indicators

    suspicious_names = [
        "paypal",
        "microsoft",
        "google",
        "amazon",
        "apple",
        "facebook",
        "instagram",
        "bank",
        "security",
        "support",
        "administrator"
    ]

    name_lower = name.lower()
    domain_lower = domain.lower()

    for keyword in suspicious_names:

        if keyword in name_lower:

            # Check whether the sender domain
            # appears unrelated to the display name
            if keyword not in domain_lower:
                indicators.append(
                    f"Possible impersonation: "
                    f"display name '{name}' "
                    f"does not match sender domain '{domain}'"
                )

            break

    return indicators