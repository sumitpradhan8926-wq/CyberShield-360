from datetime import datetime, timedelta, timezone

import jwt
import pytest
import re
import base64
import zlib
from fastapi.testclient import TestClient
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.security_report import SecurityReport
from app.models.user import User
from app.security.scan_history_store import save_scan
from app.security.pdf_reports import (
    _extract_findings,
    _risk_details,
    _risk_score_calculation,
    format_scan_timestamp,
    generate_security_report_pdf,
    sanitize_text,
)
from app.models.scan_history import ScanHistory


@pytest.fixture
def report_client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, expire_on_commit=False)
    secret = "report-test-secret-that-is-long-enough"
    monkeypatch.setattr(settings, "jwt_secret_key", secret)
    monkeypatch.setattr(settings, "jwt_algorithm", "HS256")

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestingSession() as db:
        user_a = User(username="report_a", email="report_a@example.com", password_hash="x", role="user")
        user_b = User(username="report_b", email="report_b@example.com", password_hash="x", role="user")
        db.add_all([user_a, user_b])
        db.commit()
        db.refresh(user_a)
        db.refresh(user_b)
        user_ids = (int(user_a.id), int(user_b.id))

    def token(user_id):
        now = datetime.now(timezone.utc)
        return jwt.encode(
            {
                "sub": str(user_id),
                "role": "user",
                "iat": now,
                "exp": now + timedelta(minutes=5),
                "type": "access",
            },
            secret,
            algorithm="HS256",
        )

    with TestClient(app) as client:
        yield client, TestingSession, user_ids, token

    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_report_generation_download_and_sensitive_exclusion(report_client):
    client, session_factory, user_ids, token = report_client
    secret_marker = "synthetic-password-marker-should-not-enter-pdf"
    with session_factory() as db:
        scan = save_scan(
            db,
            user_ids[0],
            "password",
            "Password strength analysis",
            40,
            "medium",
            {
                "score": 40,
                "strength": "medium",
                "password": secret_marker,
                "api_key": "secret-api-value",
                "findings": [{"issue": "Weak password", "explanation": "Improve length"}],
            },
        ).record
        scan_id = scan.id

    headers = auth_headers(token(user_ids[0]))
    generated = client.post(f"/api/v1/reports/generate/{scan_id}", headers=headers)
    assert generated.status_code == 201
    report_id = generated.json()["item"]["id"]

    duplicate = client.post(f"/api/v1/reports/generate/{scan_id}", headers=headers)
    assert duplicate.status_code == 201
    assert duplicate.json()["created"] is False

    listed = client.get("/api/v1/reports", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    detail = client.get(f"/api/v1/reports/{report_id}", headers=headers)
    assert detail.status_code == 200

    download = client.get(f"/api/v1/reports/{report_id}/download", headers=headers)
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("application/pdf")
    assert download.content.startswith(b"%PDF")
    assert secret_marker.encode() not in download.content
    assert b"secret-api-value" not in download.content


def test_report_pagination_returns_actual_user_scoped_total(report_client):
    client, session_factory, user_ids, token = report_client
    with session_factory() as db:
        for index in range(5):
            scan = save_scan(
                db,
                user_ids[0],
                "website",
                f"https://page-{index}.example",
                0,
                "SAFE",
                {},
            ).record
            db.add(
                SecurityReport(
                    user_id=user_ids[0],
                    scan_history_id=scan.id,
                    scan_type="website",
                    target=scan.target,
                    risk_score=0,
                    risk_level="SAFE",
                )
            )

        other_user_scan = save_scan(
            db,
            user_ids[1],
            "website",
            "https://other-user.example",
            0,
            "SAFE",
            {},
        ).record
        db.add(
            SecurityReport(
                user_id=user_ids[1],
                scan_history_id=other_user_scan.id,
                scan_type="website",
                target=other_user_scan.target,
                risk_score=0,
                risk_level="SAFE",
            )
        )
        db.commit()

    headers = auth_headers(token(user_ids[0]))
    first_page = client.get("/api/v1/reports?offset=0&limit=2", headers=headers)
    second_page = client.get("/api/v1/reports?offset=2&limit=2", headers=headers)
    other_user_page = client.get(
        "/api/v1/reports?offset=0&limit=2",
        headers=auth_headers(token(user_ids[1])),
    )

    assert first_page.status_code == second_page.status_code == 200
    assert first_page.json()["total"] == second_page.json()["total"] == 5
    assert first_page.json()["count"] == second_page.json()["count"] == 2
    assert first_page.json()["offset"] == 0
    assert second_page.json()["offset"] == 2
    assert not {
        report["id"] for report in first_page.json()["items"]
    }.intersection(report["id"] for report in second_page.json()["items"])
    assert other_user_page.json()["total"] == 1
    assert other_user_page.json()["items"][0]["target"] == "https://other-user.example"


def test_report_pagination_rejects_out_of_range_parameters(report_client):
    client, _, user_ids, token = report_client
    headers = auth_headers(token(user_ids[0]))

    assert client.get("/api/v1/reports?offset=100001", headers=headers).status_code == 422
    assert client.get("/api/v1/reports?limit=101", headers=headers).status_code == 422


def test_report_user_isolation_and_missing_scan(report_client):
    client, session_factory, user_ids, token = report_client
    with session_factory() as db:
        scan = save_scan(
            db,
            user_ids[0],
            "website",
            "https://example.com",
            33,
            "Medium",
            {"status": "Online", "status_code": 200},
        ).record
        scan_id = scan.id

    a_headers = auth_headers(token(user_ids[0]))
    b_headers = auth_headers(token(user_ids[1]))
    generated = client.post(f"/api/v1/reports/generate/{scan_id}", headers=a_headers)
    report_id = generated.json()["item"]["id"]

    assert client.get(f"/api/v1/reports/{report_id}", headers=b_headers).status_code == 404
    assert client.get(f"/api/v1/reports/{report_id}/download", headers=b_headers).status_code == 404
    assert client.post("/api/v1/reports/generate/999999", headers=a_headers).status_code == 404
    assert client.get("/api/v1/reports/999999", headers=a_headers).status_code == 404


def test_report_requires_authentication_and_rejects_invalid_id(report_client):
    client, _, _, _ = report_client
    assert client.get("/api/v1/reports").status_code == 401
    assert client.post("/api/v1/reports/generate/1").status_code == 401
    assert client.get("/api/v1/reports/999999").status_code == 401


def test_report_uses_one_persisted_risk_score(report_client):
    client, session_factory, user_ids, token = report_client
    with session_factory() as db:
        scan = save_scan(
            db,
            user_ids[0],
            "website",
            "https://example.com",
            25,
            "LOW",
            {
                "security_analysis": {
                    "risk_score": 80,
                    "risk_level": "HIGH",
                    "findings": [],
                },
            },
        ).record
        scan_id = scan.id

    response = client.post(
        f"/api/v1/reports/generate/{scan_id}",
        headers=auth_headers(token(user_ids[0])),
    )

    assert response.status_code == 201
    assert response.json()["item"]["risk_score"] == 25
    assert response.json()["item"]["risk_level"] == "Low"
    with session_factory() as db:
        scan = db.get(ScanHistory, scan_id)
        assert _risk_details(scan) == (25, "Low")


@pytest.mark.parametrize(
    ("risk_score", "risk_level", "expected_level"),
    [(5, "WEAK", "Medium"), (95, "STRONG", "Low")],
)
def test_password_report_risk_level_matches_strength(
    report_client,
    risk_score,
    risk_level,
    expected_level,
):
    client, session_factory, user_ids, token = report_client
    with session_factory() as db:
        scan = save_scan(
            db,
            user_ids[0],
            "password",
            "Password strength analysis",
            risk_score,
            risk_level,
            {"score": risk_score, "strength": risk_level.lower()},
        ).record
        scan_id = scan.id

    response = client.post(
        f"/api/v1/reports/generate/{scan_id}",
        headers=auth_headers(token(user_ids[0])),
    )

    assert response.status_code == 201
    assert response.json()["item"]["risk_level"] == expected_level


def test_legacy_report_metadata_uses_the_scan_result_score(report_client):
    client, session_factory, user_ids, token = report_client
    with session_factory() as db:
        scan = save_scan(
            db,
            user_ids[0],
            "website",
            "https://www.google.com",
            None,
            None,
            {
                "security_analysis": {
                    "risk_score": 28,
                    "risk_level": "Low",
                    "findings": [
                        {"issue": "Missing Strict-Transport-Security"},
                        {"issue": "Content-Security-Policy is report-only"},
                        {"issue": "Missing X-Content-Type-Options"},
                        {"issue": "Missing Referrer-Policy"},
                        {"issue": "Missing Permissions-Policy"},
                    ],
                },
            },
        ).record
        scan_id = scan.id

    headers = auth_headers(token(user_ids[0]))
    generated = client.post(
        f"/api/v1/reports/generate/{scan_id}",
        headers=headers,
    )
    report_id = generated.json()["item"]["id"]
    listed = client.get("/api/v1/reports", headers=headers)
    detail = client.get(f"/api/v1/reports/{report_id}", headers=headers)

    assert generated.json()["item"]["risk_score"] == 28
    assert listed.json()["items"][0]["risk_score"] == 28
    assert detail.json()["item"]["risk_score"] == 28


def test_html_entities_are_displayed_as_text_without_becoming_markup():
    escaped_text = sanitize_text("&amp; &lt;script&gt; &apos;quoted&apos;")
    paragraph = Paragraph(escaped_text, getSampleStyleSheet()["BodyText"])

    assert paragraph.getPlainText() == "& <script> 'quoted'"


def test_findings_include_severity_explanation_and_remediation():
    findings = _extract_findings({
        "security_analysis": {
            "findings": [{
                "issue": "Missing Content-Security-Policy",
                "severity": "high",
                "explanation": "No policy was present in the response.",
                "observed": "Header absent",
                "impact": "Browser content restrictions are not configured.",
                "recommendation": "Set a restrictive Content-Security-Policy header.",
            }],
        },
    })

    assert findings == [{
        "title": "Missing Content-Security-Policy",
        "header_name": "Content-Security-Policy",
        "severity": "High",
        "description": "No policy was present in the response.",
        "observed": "Header absent",
        "impact": "Browser content restrictions are not configured.",
        "remediation": "Set a restrictive Content-Security-Policy header.",
    }]


def test_legacy_website_score_explains_28_points():
    result = {
        "security_analysis": {
            "findings": [
                {"issue": "Missing Strict-Transport-Security"},
                {"issue": "Missing Content-Security-Policy"},
                {"issue": "Missing X-Content-Type-Options"},
                {"issue": "Missing Referrer-Policy"},
                {"issue": "Missing Permissions-Policy"},
            ],
        },
    }

    assert _risk_score_calculation("website", result, 28) == (
        "Finding contributions: 8 + 8 + 5 + 4 + 3 = 28/100."
    )


def _pdf_page_text_streams(pdf):
    objects = {
        int(match.group(1)): match.group(2)
        for match in re.finditer(rb"(\d+) 0 obj(.*?)endobj", pdf, re.DOTALL)
    }
    page_objects = [
        body for body in objects.values()
        if re.search(rb"/Type\s*/Page\b", body)
    ]
    page_streams = []
    for page in page_objects:
        content_reference = re.search(rb"/Contents\s+(\d+)\s+0\s+R", page)
        assert content_reference is not None
        content_object = objects[int(content_reference.group(1))]
        stream_match = re.search(rb"stream\r?\n(.*?)endstream", content_object, re.DOTALL)
        assert stream_match is not None
        decoded = base64.a85decode(stream_match.group(1).strip().removesuffix(b"~>"))
        page_streams.append(zlib.decompress(decoded))
    return page_streams


def test_scan_timestamp_is_explicitly_formatted_in_ist():
    timestamp = datetime(2026, 12, 13, 4, 26, 10, tzinfo=timezone.utc)

    assert format_scan_timestamp(timestamp) == (
        "13 December 2026, 9:56:10 AM IST (UTC+05:30)"
    )


def test_pdf_finding_details_flow_across_pages_without_losing_findings():
    scan = ScanHistory(
        scan_type="website",
        target="https://example.com",
        status="completed",
        risk_score=70,
        risk_level="HIGH",
        result_json={
            "security_analysis": {
                "risk_score": 70,
                "risk_level": "HIGH",
                "findings": [
                    {
                        "issue": f"Finding {number}",
                        "severity": "High",
                        "explanation": "A detailed explanation. " * 22,
                        "recommendation": "Apply the recommended remediation. " * 18,
                    }
                    for number in range(24)
                ],
            },
        },
        created_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
    )

    pdf = generate_security_report_pdf(scan, 123)
    page_streams = _pdf_page_text_streams(pdf)

    assert pdf.startswith(b"%PDF")
    assert len(page_streams) > 1
    heading_pages = [
        page for page in page_streams
        if b"Detected Security Issues" in page
    ]
    assert heading_pages
    assert any(b"Finding 0" in page for page in heading_pages)
    assert all(b"Security Recommendations" not in page for page in page_streams)
    assert pdf.rstrip().endswith(b"%%EOF")


def test_google_security_report_shows_evidence_and_explains_score_28():
    header_names = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    headers = {
        name: {
            "present": name == "X-Frame-Options",
            "value": "SAMEORIGIN" if name == "X-Frame-Options" else None,
            "applicable": True,
            "report_only": (
                name == "Content-Security-Policy"
            ),
            "report_only_value": (
                "default-src 'self'"
                if name == "Content-Security-Policy"
                else None
            ),
        }
        for name in header_names
    }
    missing_findings = [
        ("Missing Strict-Transport-Security", 8),
        ("Content-Security-Policy is report-only", 8),
        ("Missing X-Content-Type-Options", 5),
        ("Missing Referrer-Policy", 4),
        ("Missing Permissions-Policy", 3),
    ]
    scan = ScanHistory(
        scan_type="website",
        target="https://www.google.com",
        status="completed",
        risk_score=None,
        risk_level=None,
        result_json={
            "status": "Online",
            "status_code": 200,
            "http_method": "HEAD",
            "security_response_headers_complete": True,
            "security_response_headers": {
                "X-Frame-Options": "SAMEORIGIN",
                "Content-Security-Policy-Report-Only": "default-src 'self'",
            },
            "final_url": "https://www.google.com/",
            "response_time": 1.61,
            "server": {"http_version": "1.1"},
            "security_headers": headers,
            "security_analysis": {
                "risk_score": 28,
                "risk_level": "Low",
                "findings": [
                    {
                        "issue": issue,
                        "header_name": issue.split("Missing ", 1)[-1]
                        if issue.startswith("Missing ")
                        else "Content-Security-Policy",
                        "severity": "medium" if points >= 5 else "low",
                        "explanation": "The enforcing response header was not observed.",
                        "observed": (
                            "Content-Security-Policy-Report-Only: default-src 'self' "
                            "(report-only policies are not enforced)."
                            if "report-only" in issue
                            else "Not present in the original HTTP response headers."
                        ),
                        "recommendation": "Configure the enforcing response header.",
                    }
                    for issue, points in missing_findings
                ],
            },
        },
        created_at=datetime(2026, 12, 13, 4, 42, 13, tzinfo=timezone.utc),
    )

    pdf = generate_security_report_pdf(scan, 3)
    pages = _pdf_page_text_streams(pdf)
    heading_pages = [
        page for page in pages
        if b"Detected Security Issues" in page
    ]
    all_text = b"\n".join(pages)

    assert heading_pages
    assert any(b"Strict-Transport-Security" in page for page in heading_pages)
    assert b"8 + 8 + 5 + 4 + 3 = 28/100" in all_text
    assert b"X-Frame-Options" in all_text
    assert b"SAMEORIGIN" in all_text
    assert b"HTTP Response" in all_text
    assert b"HEAD" in all_text
    assert b"Original response captured" in all_text
    assert b"Content-Security-Policy-Report-Only" in all_text
    assert b"default-src" in all_text
    assert b"Website Security Header Checks" not in all_text
    assert b"Security Recommendations" not in all_text


def test_legacy_pdf_marks_unavailable_method_and_header_snapshot():
    scan = ScanHistory(
        scan_type="website",
        target="https://www.google.com",
        status="completed",
        risk_score=8,
        risk_level="LOW",
        result_json={
            "status_code": 200,
            "server": {"http_version": "1.1"},
            "response_time": 0.1,
            "security_headers": {
                "Strict-Transport-Security": {
                    "present": False,
                    "value": None,
                    "applicable": True,
                },
            },
            "security_analysis": {
                "risk_score": 8,
                "risk_level": "LOW",
                "findings": [{"issue": "Missing Strict-Transport-Security"}],
            },
        },
        created_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
    )

    pages = _pdf_page_text_streams(generate_security_report_pdf(scan, 3))
    all_text = b"\n".join(pages)

    assert b"Not recorded for this scan" in all_text
    assert b"Not retained for this scan" in all_text
    assert b"Verified Response Headers" not in all_text
    assert b"Original response captured" not in all_text
    assert b"Unknown" not in all_text
