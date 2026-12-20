from analyzer.header_parser import parse_email_header
from analyzer.sender_analyzer import analyze_sender
from analyzer.authentication import extract_authentication_results
from analyzer.spoofing_detector import detect_spoofing
from analyzer.risk_score import calculate_risk_score
from analyzer.ip_analyzer import analyze_received_headers
from analyzer.domain_analyzer import analyze_display_name


def analyze_email_header(raw_header: str):

    # 1. Parse basic email headers
    headers = parse_email_header(raw_header)

    # 2. Analyze sender information
    sender_analysis = analyze_sender(headers)

    # 3. Analyze SPF, DKIM and DMARC
    authentication = extract_authentication_results(raw_header)

    # 4. Detect spoofing indicators
    spoofing_indicators = detect_spoofing(
        headers,
        sender_analysis,
        authentication
    )

    # 5. Analyze received headers and IP addresses
    ip_analysis = analyze_received_headers(raw_header)

    # 6. Analyze sender display name
    display_name_indicators = analyze_display_name(
        sender_analysis["sender"]
    )

    spoofing_indicators.extend(
        display_name_indicators
    )

    # 7. Calculate final risk
    risk_analysis = calculate_risk_score(
        authentication,
        spoofing_indicators
    )

    return {
        "status": "success",
        "header_analysis": headers,
        "sender_analysis": sender_analysis,
        "authentication": authentication,
        "ip_analysis": ip_analysis,
        "spoofing_indicators": spoofing_indicators,
        "risk_analysis": risk_analysis
    }