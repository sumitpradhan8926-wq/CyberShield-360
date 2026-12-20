from __future__ import annotations

import io
import re
from datetime import datetime, timedelta, timezone
from html import unescape
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from app.models.scan_history import ScanHistory
from app.security.scan_history_store import get_scan_risk_values

SENSITIVE_KEYS = {
    "password", "password_hash", "passwd", "secret", "api_key", "apikey",
    "jwt", "token", "access_token", "refresh_token", "authorization",
    "raw_header", "content", "raw_password",
}
SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:bearer\s+[A-Za-z0-9._~+/=-]{20,}|AIza[A-Za-z0-9_-]{20,})"),
    re.compile(r"(?i)\b(?:password|secret|api[_ -]?key|token)\s*[=:]\s*[^\s,;]+"),
    re.compile(r"(?i)\bnonce-[A-Za-z0-9+/_=-]{8,}"),
)
TOOL_NAMES = {
    "phishing": "Phishing Detection",
    "website": "Website Security",
    "file": "File Security",
    "ip_dns": "IP / DNS",
    "qr": "QR Security",
    "email_header": "Email Header",
    "password": "Password Analysis",
    "port": "Port Scan",
    "ai": "AI Security Assistant",
}


def sanitize_text(value: object, limit: int = 3000) -> str:
    if value is None:
        return ""
    text = unescape(" ".join(str(value).replace("\r", " ").replace("\n", " ").split()))
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return escape(text[:limit], {"\"": "&quot;", "'": "&apos;"})


def format_scan_timestamp(value: datetime | None) -> str:
    if value is None:
        return "Unknown scan date"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    ist = value.astimezone(timezone(timedelta(hours=5, minutes=30)))
    hour = ist.strftime("%I").lstrip("0") or "12"
    return (
        f"{ist.strftime('%d %B %Y')}, "
        f"{hour}:{ist.strftime('%M:%S %p')} IST (UTC+05:30)"
    )


def sanitize_result(value: object, depth: int = 0):
    if depth > 4:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        output = {}
        for key, item in value.items():
            key_text = str(key).lower()
            if key_text in SENSITIVE_KEYS or key_text.endswith("_token") or key_text.endswith("_secret"):
                continue
            if key_text in {"answer", "raw_header", "content"} and depth >= 1:
                continue
            output[str(key)[:64]] = sanitize_result(item, depth + 1)
        return output
    if isinstance(value, list):
        return [sanitize_result(item, depth + 1) for item in value[:50]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return sanitize_text(value) if isinstance(value, str) else value
    return "[UNSUPPORTED]"


def _risk_details(scan: ScanHistory) -> tuple[int, str]:
    score, level = get_scan_risk_values(scan)
    if score is None:
        score = 0

    if level in {"HIGH", "CRITICAL"}:
        risk_level = "High" if level == "HIGH" else "Critical"
    elif level in {"MEDIUM", "WEAK"}:
        risk_level = "Medium"
    elif level in {"LOW", "SAFE", "STRONG"}:
        risk_level = "Low"
    elif level in {"INFO", "GUIDANCE"}:
        risk_level = "Info"
    else:
        risk_level = "Low"
    if risk_level == "Info" and score:
        if score >= 90:
            risk_level = "Critical"
        elif score >= 70:
            risk_level = "High"
        elif score >= 40:
            risk_level = "Medium"
    return int(score), risk_level


_LEGACY_WEBSITE_FINDING_POINTS = {
    "https is unavailable": 25,
    "tls certificate validation failed": 30,
    "tls certificate expires soon": 10,
    "http does not redirect to https": 10,
    "unsafe redirect blocked": 30,
    "missing strict-transport-security": 8,
    "missing content-security-policy": 8,
    "content-security-policy is report-only": 8,
    "missing x-content-type-options": 5,
    "missing x-frame-options": 5,
    "missing referrer-policy": 4,
    "missing permissions-policy": 3,
}


def _risk_score_calculation(scan_type: str, result: dict, risk_score: int) -> str | None:
    if scan_type != "website":
        return None
    analysis = result.get("security_analysis")
    raw_findings = analysis.get("findings") if isinstance(analysis, dict) else None
    if not isinstance(raw_findings, list):
        return None

    contributions = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        points = item.get("score_contribution")
        if type(points) is not int or points < 0:
            issue = str(item.get("issue") or "").strip().lower()
            points = _LEGACY_WEBSITE_FINDING_POINTS.get(issue)
        if type(points) is int and points > 0:
            contributions.append(points)

    if not contributions:
        if risk_score == 0:
            return "The recorded score is 0/100; no scored findings were stored."
        return (
            f"The scanner recorded {risk_score}/100, but per-finding weights "
            "were not stored with this scan."
        )
    raw_score = sum(contributions)
    calculated_score = min(raw_score, 100)
    if calculated_score != risk_score:
        return (
            f"The scanner recorded {risk_score}/100, but the stored finding "
            "contributions do not reconcile with that score."
        )
    factors = " + ".join(str(points) for points in contributions)
    cap_note = "; scores are capped at 100" if raw_score > 100 else ""
    return f"Finding contributions: {factors} = {calculated_score}/100{cap_note}."


def _finding_severity(item: dict, fallback: str = "Medium") -> str:
    severity = str(item.get("severity") or item.get("level") or fallback).title()
    return severity if severity in {"Critical", "High", "Medium", "Low", "Info"} else fallback


def _finding_observed(result: dict, title: str, item: dict) -> str:
    observed = item.get("observed") or item.get("actual") or item.get("value")
    if observed is not None:
        return sanitize_text(observed)
    if title.startswith("Missing ") and isinstance(result.get("security_headers"), dict):
        header_name = title.removeprefix("Missing ")
        header = result["security_headers"].get(header_name)
        if isinstance(header, dict):
            if result.get("security_response_headers_complete") is True:
                return "Not present in the original HTTP response headers."
            return (
                "The scanner recorded this header as missing, but the original "
                "response-header snapshot was not retained."
            )
    if "risk_score" in item:
        return sanitize_text(f"Risk score: {item['risk_score']}/100")
    return "No specific value was exposed by the scan."


def _finding_impact(severity: str, title: str) -> str:
    if severity in {"Critical", "High"}:
        return "This finding may expose the target to meaningful security risk and should be prioritized."
    if severity == "Medium":
        return "This finding may weaken security controls and should be reviewed promptly."
    if severity == "Low":
        return "This finding is a defensive-hardening opportunity with limited immediate exploit impact."
    if "missing" in title.lower():
        return "The missing control was not observed and should be verified against application requirements."
    return "This is informational and does not independently indicate a compromise."


def _extract_findings(result: dict) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    direct = result.get("findings")
    if isinstance(direct, list):
        for item in direct:
            if isinstance(item, dict):
                issue = item.get("issue") or item.get("title") or item.get("finding")
                explanation = item.get("explanation") or item.get("description")
                title = sanitize_text(issue or "Detected security finding")
                severity = _finding_severity(item)
                findings.append({
                    "title": title,
                    "header_name": sanitize_text(
                        item.get("header_name")
                        or (issue.removeprefix("Missing ") if isinstance(issue, str) and issue.startswith("Missing ") else "")
                    ),
                    "severity": severity,
                    "description": sanitize_text(explanation or "The scanner detected this issue."),
                    "observed": _finding_observed(result, title, item),
                    "impact": sanitize_text(item.get("impact") or _finding_impact(severity, title)),
                    "remediation": sanitize_text(item.get("recommendation") or "Review and remediate this finding."),
                })
            elif isinstance(item, str):
                findings.append({
                    "title": sanitize_text(item),
                    "severity": "Medium",
                    "description": sanitize_text(item),
                    "observed": "Reported by the scan result.",
                    "impact": "Review the finding for a possible security impact.",
                    "remediation": "Apply the scanner's remediation guidance.",
                })
    security = result.get("security_analysis")
    if isinstance(security, dict) and isinstance(security.get("findings"), list):
        for item in security["findings"]:
            if isinstance(item, dict):
                issue = item.get("issue") or item.get("title")
                explanation = item.get("explanation") or item.get("description")
                title = sanitize_text(issue or "Detected security finding")
                severity = _finding_severity(item)
                findings.append({
                    "title": title,
                    "header_name": sanitize_text(
                        item.get("header_name")
                        or (issue.removeprefix("Missing ") if isinstance(issue, str) and issue.startswith("Missing ") else "")
                    ),
                    "severity": severity,
                    "description": sanitize_text(explanation or "The scanner detected this issue."),
                    "observed": _finding_observed(result, title, item),
                    "impact": sanitize_text(item.get("impact") or _finding_impact(severity, title)),
                    "remediation": sanitize_text(item.get("recommendation") or "Configure or remediate the identified condition."),
                })
    for key in ("weaknesses", "issues", "risks", "recommendations"):
        value = result.get(key)
        if key != "recommendations" and isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    findings.append({
                        "title": sanitize_text(item),
                        "severity": "Medium",
                        "description": sanitize_text(item),
                        "observed": "Reported by the scan result.",
                        "impact": "Review the finding for a possible security impact.",
                        "remediation": "Review and apply the appropriate security control.",
                    })
                elif isinstance(item, dict):
                    title = sanitize_text(item.get("title") or item.get("issue") or "Detected security finding")
                    severity = _finding_severity(item)
                    findings.append({
                        "title": title,
                        "header_name": sanitize_text(
                            item.get("header_name")
                            or (
                                item.get("issue", "").removeprefix("Missing ")
                                if isinstance(item.get("issue"), str)
                                and item.get("issue", "").startswith("Missing ")
                                else ""
                            )
                        ),
                        "severity": severity,
                        "description": sanitize_text(item.get("description") or item.get("explanation") or "The scanner detected this issue."),
                        "observed": _finding_observed(result, title, item),
                        "impact": sanitize_text(item.get("impact") or _finding_impact(severity, title)),
                        "remediation": sanitize_text(item.get("recommendation") or "Review and remediate this finding."),
                    })
    unique: list[dict[str, str]] = []
    seen: set[str] = set()
    for finding in findings:
        if finding["title"] not in seen:
            seen.add(finding["title"])
            unique.append(finding)
    return unique[:30]


def _extract_recommendations(result: dict) -> list[str]:
    recommendations: list[str] = []
    direct = result.get("recommendations")
    if isinstance(direct, list):
        recommendations.extend(
            sanitize_text(item)
            for item in direct
            if isinstance(item, (str, dict))
        )
    security = result.get("security_analysis")
    if isinstance(security, dict) and isinstance(security.get("recommendations"), list):
        recommendations.extend(
            sanitize_text(item)
            for item in security["recommendations"]
            if isinstance(item, (str, dict))
        )
    if not recommendations:
        recommendations = ["Review the findings and apply the security controls recommended by the tool."]
    return list(dict.fromkeys(item for item in recommendations if item))[:30]


def generate_security_report_pdf(scan: ScanHistory, report_id: int) -> bytes:
    raw_result = scan.result_json if isinstance(scan.result_json, dict) else {}
    result = sanitize_result(raw_result)
    if not isinstance(result, dict):
        result = {}

    findings = _extract_findings(result)
    recommendations = _extract_recommendations(result)
    risk_score, risk_level = _risk_details(scan)
    risk_calculation = _risk_score_calculation(scan.scan_type, result, risk_score)
    scan_name = TOOL_NAMES.get(scan.scan_type, scan.scan_type.replace("_", " ").title())
    target = sanitize_text(scan.target, 512)
    scan_date = format_scan_timestamp(scan.created_at)

    output = io.BytesIO()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=30,
        textColor=colors.HexColor("#0B1F33"),
        alignment=TA_CENTER,
    )
    section_style = ParagraphStyle(
        "Section",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=19,
        textColor=colors.HexColor("#123B5D"),
        spaceBefore=10,
        spaceAfter=8,
        keepWithNext=1,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=14,
        textColor=colors.HexColor("#263746"),
    )

    def footer(canvas_object: canvas.Canvas, document):
        canvas_object.saveState()
        canvas_object.setFillColor(colors.HexColor("#66809A"))
        canvas_object.setFont("Helvetica", 8)
        canvas_object.drawString(18 * mm, 10 * mm, "CyberShield 360 - Confidential Security Report")
        canvas_object.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {document.page}")
        canvas_object.restoreState()

    doc = BaseDocTemplate(
        output,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=16 * mm,
        title=f"CyberShield 360 {scan_name} Report",
        author="CyberShield 360",
    )
    frame = Frame(
        18 * mm,
        16 * mm,
        A4[0] - 36 * mm,
        A4[1] - 34 * mm,
        id="normal",
    )
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=footer)])

    story = [
        Spacer(1, 5 * mm),
        Paragraph("CYBERSHIELD 360", title_style),
        Spacer(1, 2 * mm),
        Paragraph(f"{sanitize_text(scan_name)} Report", section_style),
        Spacer(1, 5 * mm),
        Table(
            [
                ["Report ID", f"CS360-R-{report_id:08d}"],
                ["Scan date", sanitize_text(scan_date)],
                ["Scan type", sanitize_text(scan_name)],
                ["Target", target],
                ["Overall risk score", f"{risk_score}/100"],
                ["Risk level", risk_level],
            ],
            colWidths=[42 * mm, 125 * mm],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF1F7")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#263746")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#C8D6E3")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]),
        ),
        Spacer(1, 5 * mm),
    ]

    story.extend([
        Paragraph("Executive Summary", section_style),
        Paragraph(
            sanitize_text(
                f"The {scan_name} scan completed for {target or 'the requested target'} "
                "and summarizes the observed scan results below."
            ),
            body_style,
        ),
        Spacer(1, 2 * mm),
        Paragraph("Risk Overview", section_style),
        Table(
            [
                ["Metric", "Value"],
                ["Detected issues", str(len(findings))],
                ["Scan status", sanitize_text(scan.status)],
            ],
            colWidths=[62 * mm, 105 * mm],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B5D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F7FAFC")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#C8D6E3")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]),
        ),
        Spacer(1, 3 * mm),
    ])

    if risk_calculation:
        story.extend([
            Paragraph("Risk Score Calculation", section_style),
            Paragraph(sanitize_text(risk_calculation), body_style),
            Spacer(1, 2 * mm),
        ])

    if scan.scan_type == "website":
        server = result.get("server")
        server = server if isinstance(server, dict) else {}
        response_rows = [
            ["HTTP response", sanitize_text(result.get("status_code") or "Unavailable")],
            [
                "Request method",
                sanitize_text(
                    result.get("http_method")
                    or result.get("method")
                    or "Not recorded for this scan"
                ),
            ],
            ["Final URL", sanitize_text(result.get("final_url") or target)],
            ["HTTP version", sanitize_text(server.get("http_version") or "Unknown")],
            [
                "Header snapshot",
                "Original response captured"
                if result.get("security_response_headers_complete") is True
                else "Not retained for this scan",
            ],
            ["Response time", sanitize_text(
                f"{result['response_time']} seconds"
                if result.get("response_time") is not None
                else "Unknown"
            )],
        ]
        story.extend([
            Paragraph("HTTP Response", section_style),
            Table(
                response_rows,
                colWidths=[42 * mm, 125 * mm],
                style=TableStyle([
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF1F7")),
                    ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#263746")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#C8D6E3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]),
            ),
            Spacer(1, 3 * mm),
        ])

    if findings:
        finding_cards = []
        for finding in findings:
            title = finding.get("header_name") or finding["title"]
            detail_title = (
                f"<b>Finding:</b> {finding['title']}<br/>"
                if finding.get("header_name")
                else ""
            )
            finding_cards.append([
                Paragraph(f"<b>{title}</b>", body_style),
                Paragraph(
                    detail_title
                    + f"<b>Severity:</b> {finding['severity']}<br/>"
                    f"<b>Description:</b> {finding['description']}<br/>"
                    f"<b>Observed value/status:</b> {finding['observed']}<br/>"
                    f"<b>Security impact:</b> {finding['impact']}<br/>"
                    f"<b>Recommended remediation:</b> {finding['remediation']}",
                    body_style,
                ),
                Spacer(1, 3 * mm),
            ])
        story.append(KeepTogether([
            Paragraph("Detected Security Issues", section_style),
            *finding_cards[0],
        ]))
        story.extend(KeepTogether(card) for card in finding_cards[1:])
    else:
        story.append(KeepTogether([
            Paragraph("Detected Security Issues", section_style),
            Paragraph("No detailed findings were recorded for this completed scan.", body_style),
        ]))

    security_headers = result.get("security_headers")
    if isinstance(security_headers, dict) and security_headers:
        header_rows = []
        response_snapshot = result.get("security_response_headers")
        snapshot_complete = result.get("security_response_headers_complete") is True
        if snapshot_complete and isinstance(response_snapshot, dict):
            for name, value in response_snapshot.items():
                if name == "Content-Security-Policy-Report-Only":
                    continue
                header_rows.append([
                    Paragraph(sanitize_text(name), body_style),
                    Paragraph("Present", body_style),
                    Paragraph(sanitize_text(value or "Present without a value"), body_style),
                ])
        else:
            for name, details in security_headers.items():
                if not isinstance(details, dict):
                    continue
                present = details.get("present") is True
                applicable = details.get("applicable") is True
                if not present and applicable:
                    continue
                status = "Present" if present else "Not evaluated"
                value = (
                    details.get("value") or "Present without a value"
                    if present
                    else "Not applicable to this response"
                )
                header_rows.append([
                    Paragraph(sanitize_text(name), body_style),
                    Paragraph(sanitize_text(status), body_style),
                    Paragraph(sanitize_text(value), body_style),
                ])
        if header_rows:
            story.extend([
                Spacer(1, 3 * mm),
                Paragraph(
                    "Verified Response Headers"
                    if snapshot_complete
                    else "Recorded Header Checks (original snapshot unavailable)",
                    section_style,
                ),
            ])
            story.append(Table(
                [["Header", "Result", "Observed value"]] + header_rows,
                colWidths=[48 * mm, 31 * mm, 88 * mm],
                repeatRows=1,
                splitByRow=1,
                style=TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B5D")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F7FAFC")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#C8D6E3")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]),
            ))

    finding_remediations = {
        finding["remediation"].lower()
        for finding in findings
        if finding.get("remediation")
    }
    remaining_recommendations = [
        item for item in recommendations
        if item.lower() not in finding_remediations
    ]
    if remaining_recommendations:
        story.extend([
            Spacer(1, 3 * mm),
            Paragraph("Additional Recommendations", section_style),
        ])
        for recommendation in remaining_recommendations:
            story.append(Paragraph(f"• {recommendation}", body_style))

    if scan.scan_type != "website":
        safe_summary_keys = [
            "status", "status_code", "lookup_status", "strength", "score",
            "summary", "risk_score", "risk_level", "https_available",
            "response_time", "open_ports", "closed_ports", "blocked_ports",
            "unknown_ports", "unknown_count",
        ]
        summary_values = [
            (key, result.get(key))
            for key in safe_summary_keys
            if result.get(key) is not None
        ]
        if summary_values:
            story.extend([
                Spacer(1, 3 * mm),
                Paragraph("Scan Details", section_style),
            ])
            for key, value in summary_values:
                story.append(Paragraph(
                    f"<b>{sanitize_text(key.replace('_', ' ').title())}:</b> "
                    f"{sanitize_text(value)}",
                    body_style,
                ))

    doc.build(story)
    return output.getvalue()
