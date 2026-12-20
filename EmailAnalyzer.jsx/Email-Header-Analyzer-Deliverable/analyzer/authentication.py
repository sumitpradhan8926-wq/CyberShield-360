import re


AUTH_STATUS = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror"
}


def extract_authentication_results(raw_header: str) -> dict:
    """
    Extract SPF, DKIM and DMARC results from
    Authentication-Results headers.
    """

    result = {
        "spf": "none",
        "dkim": "none",
        "dmarc": "none"
    }

    # Find Authentication-Results headers
    matches = re.findall(
        r"Authentication-Results:\s*(.*?)(?=\n\S|\Z)",
        raw_header,
        re.IGNORECASE | re.DOTALL
    )

    if not matches:
        return result

    auth_text = " ".join(matches)

    # Extract SPF
    spf_match = re.search(
        r"\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
        auth_text,
        re.IGNORECASE
    )

    if spf_match:
        result["spf"] = spf_match.group(1).lower()

    # Extract DKIM
    dkim_match = re.search(
        r"\bdkim\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
        auth_text,
        re.IGNORECASE
    )

    if dkim_match:
        result["dkim"] = dkim_match.group(1).lower()

    # Extract DMARC
    dmarc_match = re.search(
        r"\bdmarc\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
        auth_text,
        re.IGNORECASE
    )

    if dmarc_match:
        result["dmarc"] = dmarc_match.group(1).lower()

    return result