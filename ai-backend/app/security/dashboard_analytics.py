from __future__ import annotations

import csv
import io
import re
from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
from html import escape
from types import SimpleNamespace
from zoneinfo import ZoneInfo

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Circle, Drawing, Line, Rect, String, Wedge
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan_history import ScanHistory
from app.models.security_alert import SecurityAlert
from app.security.scan_history_store import get_scan_risk_values

ANALYTICS_TOOLS = (
    ("phishing", "Phishing Detector"),
    ("website", "Website Security Checker"),
    ("file", "File Security"),
    ("ip_dns", "IP/DNS Scanner"),
    ("qr", "QR Scanner"),
    ("email_header", "Email Header Analyzer"),
    ("password", "Password Analyzer"),
    ("port", "Port Scanner"),
    ("ai", "AI Security Assistant"),
)
RISK_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
PERIOD_DAYS = {"7d": 7, "30d": 30, "90d": 90}
TIMEZONES = {
    "UTC": timezone.utc,
    "IST": ZoneInfo("Asia/Kolkata"),
}
TIMEZONE_LABELS = {
    "UTC": "UTC",
    "IST": "IST (Asia/Kolkata)",
}
_SECRET_VALUE = re.compile(
    r"(?i)\b(?:password|api[_ -]?key|secret|token)\s*[:=]\s*\S+"
)
_URL = re.compile(r"(?i)\bhttps?://\S+")
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_NONCE = re.compile(r"(?i)\bnonce-[A-Za-z0-9+/_=-]{8,}")


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _risk_level(record) -> str:
    raw_level = str(record.risk_level or "").strip().upper()
    if raw_level == "WEAK":
        return "MEDIUM"
    if raw_level in {"STRONG", "SAFE", "INFO", "GUIDANCE"}:
        return "LOW"
    score, level = get_scan_risk_values(record)
    normalized = str(level or "").strip().upper()
    if normalized in RISK_LEVELS:
        return normalized

    if type(score) is int:
        if score >= 90:
            return "CRITICAL"
        if score >= 70:
            return "HIGH"
        if score >= 40:
            return "MEDIUM"
    return "LOW"


def _finding_list(result: object) -> list:
    if not isinstance(result, dict):
        return []
    analysis = result.get("security_analysis")
    if isinstance(analysis, dict) and isinstance(analysis.get("findings"), list):
        return analysis["findings"]
    findings = result.get("findings")
    return findings if isinstance(findings, list) else []


def _finding_name(finding: object) -> str | None:
    if not isinstance(finding, dict):
        return None
    severity = str(finding.get("severity") or "").strip().lower()
    if severity in {"info", "informational", "guidance"}:
        return None
    value = (
        finding.get("issue")
        or finding.get("title")
        or finding.get("name")
        or finding.get("code")
    )
    if not isinstance(value, str):
        return None
    name = " ".join(value.split())
    if not name or name.lower() in {
        "no suspicious indicators detected",
        "no findings",
        "no threats detected",
    }:
        return None
    name = _SECRET_VALUE.sub("[REDACTED]", name)
    name = _NONCE.sub("nonce-[REDACTED]", name)
    name = _URL.sub("[URL]", name)
    name = _EMAIL.sub("[EMAIL]", name)
    return name[:120]


def _month_key(value: date) -> str:
    return f"{value.year:04d}-{value.month:02d}"


def _shift_month(value: date, offset: int) -> date:
    month_index = value.year * 12 + value.month - 1 + offset
    year, month = divmod(month_index, 12)
    return date(year, month + 1, 1)


def _period_start(period: str, now: datetime) -> datetime | None:
    days = PERIOD_DAYS.get(period)
    if days is None:
        return None
    first_day = now.date() - timedelta(days=days - 1)
    return datetime.combine(first_day, time.min, tzinfo=now.tzinfo)


def get_dashboard_analytics(
    db: Session,
    user_id: int,
    period: str,
    timezone_name: str = "UTC",
    now: datetime | None = None,
) -> dict:
    if timezone_name not in TIMEZONES:
        raise ValueError("Unsupported analytics timezone.")
    if period not in {*PERIOD_DAYS, "all"}:
        raise ValueError("Unsupported analytics period.")
    selected_zone = TIMEZONES[timezone_name]
    now_utc = _as_utc(now or datetime.now(timezone.utc))
    local_now = now_utc.astimezone(selected_zone)
    start = _period_start(period, local_now)
    start_utc = start.astimezone(timezone.utc) if start else None
    today = local_now.date()
    daily_start = datetime.combine(
        today,
        time.min,
        tzinfo=selected_zone,
    ).astimezone(timezone.utc)
    week_start = datetime.combine(
        today - timedelta(days=6),
        time.min,
        tzinfo=selected_zone,
    ).astimezone(timezone.utc)
    month_start = datetime.combine(
        today - timedelta(days=29),
        time.min,
        tzinfo=selected_zone,
    ).astimezone(timezone.utc)
    filters = [
        ScanHistory.user_id == user_id,
        ScanHistory.created_at <= now_utc,
    ]
    if start_utc is not None:
        filters.append(ScanHistory.created_at >= start_utc)

    rows = db.execute(
        select(
            ScanHistory.id,
            ScanHistory.scan_type,
            ScanHistory.target,
            ScanHistory.status,
            ScanHistory.risk_score,
            ScanHistory.risk_level,
            ScanHistory.result_json,
            ScanHistory.created_at,
        )
        .where(*filters)
        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
    ).all()

    tool_labels = dict(ANALYTICS_TOOLS)
    tool_counts = Counter({scan_type: 0 for scan_type, _ in ANALYTICS_TOOLS})
    risk_counts = Counter({level: 0 for level in RISK_LEVELS})
    daily_counts: Counter[str] = Counter()
    monthly_threat_counts: Counter[str] = Counter()
    threat_counts: Counter[str] = Counter()
    successful = failed = in_progress = 0
    daily_scans = weekly_scans = monthly_scans = 0
    recent_scans = []
    earliest_day = today

    for row in rows:
        created_at_utc = _as_utc(row.created_at)
        created_at = created_at_utc.astimezone(selected_zone)
        scan_day = created_at.date()
        scan_type = row.scan_type
        tool_counts[scan_type] += 1
        daily_counts[scan_day.isoformat()] += 1
        earliest_day = min(earliest_day, scan_day)

        if created_at_utc >= daily_start:
            daily_scans += 1
        if created_at_utc >= week_start:
            weekly_scans += 1
        if created_at_utc >= month_start:
            monthly_scans += 1

        status_value = str(row.status or "").strip().lower()
        if status_value == "completed":
            successful += 1
        elif status_value in {"failed", "error", "cancelled"}:
            failed += 1
        else:
            in_progress += 1

        record = SimpleNamespace(
            risk_score=row.risk_score,
            risk_level=row.risk_level,
            result_json=row.result_json,
        )
        level = _risk_level(record)
        risk_counts[level] += 1
        result = row.result_json if isinstance(row.result_json, dict) else {}
        findings = _finding_list(result)
        for finding in findings:
            name = _finding_name(finding)
            if name:
                threat_counts[name] += 1
                monthly_threat_counts[_month_key(scan_day)] += 1

        if len(recent_scans) < 5:
            score, _ = get_scan_risk_values(record)
            recent_scans.append({
                "id": row.id,
                "scan_type": scan_type,
                "tool_name": tool_labels.get(scan_type, scan_type.replace("_", " ").title()),
                "target": row.target,
                "status": row.status,
                "risk_level": level,
                "risk_score": score,
                "created_at": created_at.isoformat(),
            })

    total_scans = len(rows)
    risky_scans = total_scans - risk_counts["LOW"]
    activity_start = (
        start.date()
        if start is not None
        else max(earliest_day, today - timedelta(days=364))
    )
    scan_activity = []
    day_count = (today - activity_start).days + 1
    for offset in range(max(day_count, 0)):
        day = activity_start + timedelta(days=offset)
        scan_activity.append({
            "date": day.isoformat(),
            "count": daily_counts.get(day.isoformat(), 0),
        })

    monthly_start = (
        date(start.year, start.month, 1)
        if start is not None
        else max(_shift_month(date(today.year, today.month, 1), -35),
                 date(earliest_day.year, earliest_day.month, 1))
    )
    month_activity = []
    month_offset = 0
    while True:
        month = _shift_month(monthly_start, month_offset)
        if month > date(today.year, today.month, 1):
            break
        key = _month_key(month)
        month_activity.append({
            "month": key,
            "count": monthly_threat_counts.get(key, 0),
        })
        month_offset += 1

    alert_filters = [
        SecurityAlert.user_id == user_id,
        SecurityAlert.created_at <= now_utc,
    ]
    if start_utc is not None:
        alert_filters.append(SecurityAlert.created_at >= start_utc)
    alert_rows = db.scalars(
        select(SecurityAlert)
        .where(*alert_filters)
        .order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc())
        .limit(5)
    ).all()
    latest_alerts = [
        {
            "id": alert.id,
            "title": alert.title,
            "target": alert.target,
            "severity": alert.severity,
            "status": alert.status,
            "created_at": (
                _as_utc(alert.created_at).astimezone(selected_zone).isoformat()
                if alert.created_at
                else None
            ),
        }
        for alert in alert_rows
    ]

    return {
        "period": period,
        "timezone": timezone_name,
        "timezone_label": TIMEZONE_LABELS[timezone_name],
        "range_start": start.isoformat() if start else None,
        "range_end": local_now.isoformat(),
        "metric_definitions": {
            "daily_scans": (
                f"Scans dated today since 00:00 ({TIMEZONE_LABELS[timezone_name]})."
            ),
            "weekly_scans": (
                "Scans dated today and the previous 6 calendar days "
                f"({TIMEZONE_LABELS[timezone_name]})."
            ),
            "monthly_scans": (
                "Scans dated today and the previous 29 calendar days "
                f"({TIMEZONE_LABELS[timezone_name]})."
            ),
        },
        "series_note": (
            "Daily and monthly chart series are limited to the most recent "
            "365 days and 36 months for all-time filters."
            if period == "all"
            else None
        ),
        "summary": {
            "total_scans": total_scans,
            "total_threats": sum(threat_counts.values()),
            "risky_scans": risky_scans,
            "safe_scans": risk_counts["LOW"],
            "successful_scans": successful,
            "failed_scans": failed,
            "in_progress_scans": in_progress,
            "daily_scans": daily_scans,
            "weekly_scans": weekly_scans,
            "monthly_scans": monthly_scans,
        },
        "risk_distribution": [
            {"level": level, "count": risk_counts[level]}
            for level in RISK_LEVELS
        ],
        "scan_activity": scan_activity,
        "tool_wise_counts": [
            {
                "scan_type": scan_type,
                "tool_name": tool_name,
                "count": tool_counts[scan_type],
            }
            for scan_type, tool_name in ANALYTICS_TOOLS
        ],
        "monthly_threat_trends": month_activity,
        "top_threats": [
            {"name": name, "count": count}
            for name, count in sorted(
                threat_counts.items(),
                key=lambda entry: (-entry[1], entry[0].lower()),
            )[:5]
        ],
        "recent_scans": recent_scans,
        "latest_alerts": latest_alerts,
    }


def _csv_value(value: object) -> str:
    text = str(value if value is not None else "")
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def analytics_csv(data: dict) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("Section", "Metric", "Value"))
    writer.writerow(("Metadata", "Period", _csv_value(data["period"])))
    writer.writerow(("Metadata", "Timezone", _csv_value(data["timezone_label"])))
    writer.writerow(("Metadata", "Range start", _csv_value(data["range_start"])))
    writer.writerow(("Metadata", "Range end", _csv_value(data["range_end"])))
    for metric, definition in data["metric_definitions"].items():
        writer.writerow(("Metric definition", _csv_value(metric), _csv_value(definition)))
    for name, value in data["summary"].items():
        writer.writerow(("Summary", _csv_value(name), _csv_value(value)))
    for item in data["risk_distribution"]:
        writer.writerow(("Risk distribution", _csv_value(item["level"]), item["count"]))
    for item in data["tool_wise_counts"]:
        writer.writerow(("Tool usage", _csv_value(item["tool_name"]), item["count"]))
    for item in data["top_threats"]:
        writer.writerow(("Frequent findings", _csv_value(item["name"]), item["count"]))
    for item in data["scan_activity"]:
        writer.writerow(("Daily scans", _csv_value(item["date"]), item["count"]))
    for item in data["monthly_threat_trends"]:
        writer.writerow(("Monthly findings", _csv_value(item["month"]), item["count"]))
    return output.getvalue().encode("utf-8-sig")


def _risk_distribution_chart(data: dict) -> Drawing:
    drawing = Drawing(204, 154)
    colors_by_level = {
        "CRITICAL": colors.HexColor("#bf4160"),
        "HIGH": colors.HexColor("#e45a57"),
        "MEDIUM": colors.HexColor("#e7a52f"),
        "LOW": colors.HexColor("#28a879"),
    }
    counts = [
        (item["level"], max(0, int(item["count"])))
        for item in data["risk_distribution"]
    ]
    total = sum(count for _, count in counts)
    center_x, center_y, radius = 58, 82, 45
    angle = 90
    if total:
        for level, count in counts:
            if not count:
                continue
            next_angle = angle - (count / total) * 360
            drawing.add(Wedge(
                center_x,
                center_y,
                radius,
                next_angle,
                angle,
                fillColor=colors_by_level[level],
                strokeColor=colors.white,
                strokeWidth=0.5,
            ))
            angle = next_angle
    else:
        drawing.add(Circle(
            center_x,
            center_y,
            radius,
            fillColor=colors.HexColor("#eaf0f5"),
            strokeColor=colors.HexColor("#eaf0f5"),
        ))
    drawing.add(Circle(
        center_x,
        center_y,
        26,
        fillColor=colors.white,
        strokeColor=colors.white,
    ))
    drawing.add(String(
        center_x,
        center_y + 2,
        str(total),
        textAnchor="middle",
        fontName="Helvetica-Bold",
        fontSize=14,
        fillColor=colors.HexColor("#123B5D"),
    ))
    drawing.add(String(
        center_x,
        center_y - 11,
        "SCANS",
        textAnchor="middle",
        fontSize=6,
        fillColor=colors.HexColor("#60758A"),
    ))
    for index, (level, count) in enumerate(counts):
        y = 124 - index * 24
        drawing.add(Rect(
            116,
            y - 2,
            7,
            7,
            fillColor=colors_by_level[level],
            strokeColor=colors_by_level[level],
        ))
        drawing.add(String(
            128,
            y,
            level.title(),
            fontSize=7,
            fillColor=colors.HexColor("#31465A"),
        ))
        drawing.add(String(
            201,
            y,
            str(count),
            textAnchor="end",
            fontName="Helvetica-Bold",
            fontSize=7,
            fillColor=colors.HexColor("#123B5D"),
        ))
    return drawing


def _tool_usage_chart(data: dict) -> Drawing:
    drawing = Drawing(286, 154)
    max_count = max(
        1,
        *(int(item["count"]) for item in data["tool_wise_counts"]),
    )
    bar_x = 132
    bar_width = 122
    for index, item in enumerate(data["tool_wise_counts"]):
        y = 137 - index * 16
        count = max(0, int(item["count"]))
        drawing.add(String(
            0,
            y,
            item["tool_name"],
            fontSize=6.5,
            fillColor=colors.HexColor("#31465A"),
        ))
        drawing.add(Rect(
            bar_x,
            y - 1,
            bar_width,
            6,
            fillColor=colors.HexColor("#EAF0F5"),
            strokeColor=colors.HexColor("#EAF0F5"),
        ))
        if count:
            drawing.add(Rect(
                bar_x,
                y - 1,
                bar_width * count / max_count,
                6,
                fillColor=colors.HexColor("#2386C8"),
                strokeColor=colors.HexColor("#2386C8"),
            ))
        drawing.add(String(
            282,
            y,
            str(count),
            textAnchor="end",
            fontName="Helvetica-Bold",
            fontSize=6.5,
            fillColor=colors.HexColor("#123B5D"),
        ))
    return drawing


def _activity_chart(
    items: list[dict],
    value_key: str,
    date_key: str,
    width: int,
    height: int,
    color: colors.Color,
) -> Drawing:
    drawing = Drawing(width, height)
    left, right = 31, width - 12
    bottom, top = 25, height - 15
    plot_height = top - bottom
    values = [max(0, int(item[value_key])) for item in items]
    max_value = max(values, default=0)
    scale_max = max(1, max_value)

    for fraction in (0, 0.5, 1):
        y = bottom + plot_height * fraction
        drawing.add(Line(
            left,
            y,
            right,
            y,
            strokeColor=colors.HexColor("#DCE5EC"),
            strokeWidth=0.5,
        ))
        drawing.add(String(
            0,
            y - 2,
            str(round(scale_max * fraction)),
            fontSize=6,
            fillColor=colors.HexColor("#65798B"),
        ))

    if values:
        points = []
        for index, value in enumerate(values):
            x = (
                (left + right) / 2
                if len(values) == 1
                else left + index / (len(values) - 1) * (right - left)
            )
            y = bottom + (value / scale_max) * plot_height
            points.append((x, y))
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            drawing.add(Line(
                x1,
                y1,
                x2,
                y2,
                strokeColor=color,
                strokeWidth=1.5,
            ))
        if len(points) == 1:
            drawing.add(Circle(
                points[0][0],
                points[0][1],
                2.5,
                fillColor=color,
                strokeColor=color,
            ))
        labels = (0, len(items) // 2, len(items) - 1)
        for index in dict.fromkeys(labels):
            label = str(items[index][date_key])
            if len(label) > 10:
                label = label[-5:] if date_key == "date" else label
            x = points[index][0]
            anchor = "start" if index == 0 else "end" if index == len(items) - 1 else "middle"
            drawing.add(String(
                x,
                7,
                label,
                textAnchor=anchor,
                fontSize=6,
                fillColor=colors.HexColor("#65798B"),
            ))
    else:
        drawing.add(String(
            (left + right) / 2,
            bottom + plot_height / 2,
            "No data for this period",
            textAnchor="middle",
            fontSize=8,
            fillColor=colors.HexColor("#65798B"),
        ))
    return drawing


def analytics_pdf(data: dict) -> bytes:
    output = io.BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=14 * mm,
        leftMargin=14 * mm,
        topMargin=12 * mm,
        bottomMargin=12 * mm,
        title="CyberShield 360 Security Analytics",
    )
    styles = getSampleStyleSheet()
    styles["Title"].fontName = "Helvetica-Bold"
    styles["Title"].fontSize = 17
    styles["Title"].leading = 20
    styles["Title"].textColor = colors.HexColor("#123B5D")
    styles["Title"].spaceAfter = 2
    styles["Heading2"].fontName = "Helvetica-Bold"
    styles["Heading2"].fontSize = 9
    styles["Heading2"].leading = 11
    styles["Heading2"].textColor = colors.HexColor("#123B5D")
    styles["Heading2"].spaceBefore = 4
    styles["Heading2"].spaceAfter = 3
    styles["BodyText"].fontSize = 7
    styles["BodyText"].leading = 9
    styles["BodyText"].textColor = colors.HexColor("#31465A")

    summary_labels = (
        ("Total scans", "total_scans"),
        ("Threats detected", "total_threats"),
        ("Risky scans", "risky_scans"),
        ("Safe scans", "safe_scans"),
        ("Successful", "successful_scans"),
        ("Failed", "failed_scans"),
        ("Daily scans", "daily_scans"),
        ("Weekly scans", "weekly_scans"),
        ("Monthly scans", "monthly_scans"),
    )
    summary_cells = [
        Paragraph(
            (
                f'<font size="6" color="#65798B">{escape(label.upper())}</font>'
                f'<br/><font size="15" color="#123B5D"><b>'
                f'{int(data["summary"][key])}</b></font>'
            ),
            styles["BodyText"],
        )
        for label, key in summary_labels
    ]
    content_width = A4[0] - 28 * mm
    summary_table = Table(
        [
            summary_cells[:3],
            summary_cells[3:6],
            summary_cells[6:9],
        ],
        colWidths=[content_width / 3] * 3,
        splitByRow=0,
    )
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F2F6F9")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#D8E2EA")),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D8E2EA")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    metric_definitions = data["metric_definitions"]
    definitions = "<br/>".join(
        (
            f"<b>{escape(label)}:</b> "
            f"{escape(metric_definitions[key])}"
        )
        for label, key in (
            ("Daily scans", "daily_scans"),
            ("Weekly scans", "weekly_scans"),
            ("Monthly scans", "monthly_scans"),
        )
    )
    formatted_as_of = datetime.fromisoformat(data["range_end"]).strftime(
        "%b %d, %Y %I:%M %p"
    )
    header = [
        Paragraph("CyberShield 360 | Security Analytics", styles["Title"]),
        Paragraph(
            (
                f"Period: {escape(data['period'])} | "
                f"Timezone: {escape(data['timezone_label'])} | "
                f"As of {escape(formatted_as_of)}"
            ),
            styles["BodyText"],
        ),
        Spacer(1, 4),
    ]
    story = [
        KeepTogether([
            *header,
            summary_table,
            Spacer(1, 3),
            Paragraph(definitions, styles["BodyText"]),
        ]),
    ]
    charts_row = Table(
        [[
            _risk_distribution_chart(data),
            _tool_usage_chart(data),
        ]],
        colWidths=[content_width * 0.42, content_width * 0.58],
        splitByRow=0,
    )
    charts_row.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#D8E2EA")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D8E2EA")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(KeepTogether([
        Paragraph("Risk distribution and tool usage", styles["Heading2"]),
        charts_row,
    ]))
    story.append(KeepTogether([
        Paragraph("Daily scan activity", styles["Heading2"]),
        _activity_chart(
            data["scan_activity"],
            "count",
            "date",
            int(content_width),
            112,
            colors.HexColor("#2386C8"),
        ),
    ]))
    monthly_chart = _activity_chart(
        data["monthly_threat_trends"],
        "count",
        "month",
        int(content_width * 0.49),
        105,
        colors.HexColor("#C75D58"),
    )
    monthly_heading = Paragraph("Monthly threat trends", styles["Heading2"])
    findings = data["top_threats"]
    finding_rows = [
        [
            Paragraph("<b>Frequent findings</b>", styles["BodyText"]),
            Paragraph("<b>Count</b>", styles["BodyText"]),
        ],
    ]
    finding_rows.extend(
        [
            Paragraph(escape(item["name"]), styles["BodyText"]),
            str(item["count"]),
        ]
        for item in findings[:5]
    )
    if len(finding_rows) == 1:
        finding_rows.append([
            Paragraph("No findings recorded", styles["BodyText"]),
            "0",
        ])
    findings_table = Table(
        finding_rows,
        colWidths=[content_width * 0.35, content_width * 0.10],
        splitByRow=0,
    )
    findings_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F6F9")),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#D8E2EA")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D8E2EA")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, -1), "RIGHT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    findings_heading = Paragraph("Most frequent findings", styles["Heading2"])
    final_row = Table(
        [[
            Table([[monthly_heading], [monthly_chart]], colWidths=[content_width * 0.51]),
            Table([[findings_heading], [findings_table]], colWidths=[content_width * 0.48]),
        ]],
        colWidths=[content_width * 0.52, content_width * 0.48],
        splitByRow=0,
    )
    final_row.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(KeepTogether([final_row]))
    document.build(story)
    return output.getvalue()
