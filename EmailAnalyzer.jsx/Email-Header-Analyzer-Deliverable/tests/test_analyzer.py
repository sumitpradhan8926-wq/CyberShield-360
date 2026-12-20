from analyzer.header_parser import parse_email_header
from analyzer.sender_analyzer import analyze_sender
from analyzer.authentication import extract_authentication_results
from analyzer.spoofing_detector import detect_spoofing
from analyzer.risk_score import calculate_risk_score
from analyzer.ip_analyzer import analyze_received_headers
from analyzer.domain_analyzer import analyze_display_name
from analyzer.email_header_analyzer import analyze_email_header


def test_legitimate_email():
    raw_header = (
        "From: Google <no-reply@google.com>\n"
        "To: user@gmail.com\n"
        "Subject: Security Alert\n"
        "Date: Sun, 23 Aug 2026 10:30:00 +0000\n"
        "Reply-To: no-reply@google.com\n"
        "Return-Path: <no-reply@google.com>\n"
        "Authentication-Results: mail.google.com; "
        "spf=pass; dkim=pass; dmarc=pass;"
    )

    headers = parse_email_header(raw_header)
    sender = analyze_sender(headers)
    auth = extract_authentication_results(raw_header)
    spoofing = detect_spoofing(headers, sender, auth)
    risk = calculate_risk_score(auth, spoofing)

    assert headers["from"] == "Google <no-reply@google.com>"
    assert sender["sender"]["domain"] == "google.com"

    assert auth["spf"] == "pass"
    assert auth["dkim"] == "pass"
    assert auth["dmarc"] == "pass"

    assert spoofing == []

    assert risk["risk_score"] == 0
    assert risk["risk_level"] == "LOW"
    assert risk["suspicious"] is False


def test_suspicious_email():
    raw_header = (
        "From: PayPal Security <attacker@gmail.com>\n"
        "To: victim@gmail.com\n"
        "Subject: Urgent Account Verification\n"
        "Reply-To: attacker@gmail.com\n"
        "Return-Path: <attacker@gmail.com>\n"
        "Authentication-Results: mail.example.com; "
        "spf=fail; dkim=fail; dmarc=fail;"
    )

    headers = parse_email_header(raw_header)
    sender = analyze_sender(headers)
    auth = extract_authentication_results(raw_header)
    spoofing = detect_spoofing(headers, sender, auth)

    display_indicators = analyze_display_name(
        sender["sender"]
    )

    spoofing.extend(display_indicators)

    risk = calculate_risk_score(auth, spoofing)

    assert auth["spf"] == "fail"
    assert auth["dkim"] == "fail"
    assert auth["dmarc"] == "fail"

    assert len(spoofing) >= 4

    assert risk["risk_score"] == 80
    assert risk["risk_level"] == "CRITICAL"
    assert risk["suspicious"] is True


def test_missing_authentication():
    raw_header = (
        "From: test@example.com\n"
        "To: user@gmail.com\n"
        "Subject: Test Email\n"
    )

    headers = parse_email_header(raw_header)
    sender = analyze_sender(headers)
    auth = extract_authentication_results(raw_header)
    spoofing = detect_spoofing(headers, sender, auth)
    risk = calculate_risk_score(auth, spoofing)

    assert auth["spf"] == "none"
    assert auth["dkim"] == "none"
    assert auth["dmarc"] == "none"

    assert len(spoofing) >= 1

    assert risk["suspicious"] is False


def test_received_ip_analysis():
    raw_header = (
        "Received: from mail.example.com "
        "(203.0.113.45)\n"
        "Received: from internal.local "
        "(192.168.1.10)"
    )

    result = analyze_received_headers(raw_header)

    assert result["received_hops"] == 2
    assert "203.0.113.45" in result["source_ips"]
    assert "192.168.1.10" in result["source_ips"]


def test_email_header_analyzer():
    raw_header = (
        "From: Google <no-reply@google.com>\n"
        "To: user@gmail.com\n"
        "Subject: Security Alert\n"
        "Date: Sun, 23 Aug 2026 10:30:00 +0000\n"
        "Reply-To: no-reply@google.com\n"
        "Return-Path: <no-reply@google.com>\n"
        "Authentication-Results: mail.google.com; "
        "spf=pass; dkim=pass; dmarc=pass;"
    )

    result = analyze_email_header(raw_header)

    assert result["status"] == "success"
    assert "header_analysis" in result
    assert "sender_analysis" in result
    assert "authentication" in result
    assert "ip_analysis" in result
    assert "spoofing_indicators" in result
    assert "risk_analysis" in result