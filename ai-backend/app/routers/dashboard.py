from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal
from types import SimpleNamespace

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.scan_history import ScanHistory
from app.models.user import User
from app.security.auth import get_current_user
from app.security.dashboard_analytics import (
    analytics_csv,
    analytics_pdf,
    get_dashboard_analytics,
)
from app.security.scan_history_store import get_scan_risk_values

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])
AnalyticsPeriod = Literal["7d", "30d", "90d", "all"]
AnalyticsFormat = Literal["csv", "pdf"]
AnalyticsTimezone = Literal["UTC", "IST"]


def _classify_risk(record) -> str:
    level = str(record.risk_level or "").upper()
    if level in {"HIGH", "CRITICAL"}:
        return "high"
    if level in {"MEDIUM", "WEAK"}:
        return "medium"
    if level in {"LOW", "SAFE", "STRONG"}:
        return "low"
    if record.risk_score is not None:
        if record.risk_score >= 70:
            return "high"
        if record.risk_score >= 40:
            return "medium"
    return "low"


@router.get("/stats")
def dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user_filter = ScanHistory.user_id == current_user.id
    total = db.scalar(select(func.count(ScanHistory.id)).where(user_filter)) or 0

    rows = db.execute(
        select(
            ScanHistory.risk_level,
            ScanHistory.risk_score,
            ScanHistory.result_json,
        ).where(user_filter)
    ).all()
    counts = {"high": 0, "medium": 0, "low": 0}
    for level, score, result in rows:
        score, level = get_scan_risk_values(
            SimpleNamespace(
                risk_level=level,
                risk_score=score,
                result_json=result,
            )
        )
        record = SimpleNamespace(risk_level=level, risk_score=score)
        counts[_classify_risk(record)] += 1

    high = counts["high"]
    medium = counts["medium"]
    low = counts["low"]

    recent_records = db.scalars(
        select(ScanHistory)
        .where(user_filter)
        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
        .limit(5)
    ).all()
    recent_scans = []
    for record in recent_records:
        risk_score, risk_level = get_scan_risk_values(record)
        recent_scans.append({
            "id": record.id,
            "scan_type": record.scan_type,
            "target": record.target,
            "risk_level": _classify_risk(
                SimpleNamespace(risk_level=risk_level, risk_score=risk_score)
            ).upper(),
            "risk_score": risk_score,
            "created_at": record.created_at.isoformat() if record.created_at else None,
        })

    tool_rows = db.execute(
        select(ScanHistory.scan_type, func.count(ScanHistory.id))
        .where(user_filter)
        .group_by(ScanHistory.scan_type)
        .order_by(func.count(ScanHistory.id).desc(), ScanHistory.scan_type.asc())
    ).all()
    tool_wise_counts = [
        {"scan_type": scan_type, "count": int(count)}
        for scan_type, count in tool_rows
    ]

    now = datetime.now(timezone.utc)
    since = now - timedelta(days=30)
    activity_records = db.execute(
        select(ScanHistory.created_at).where(
            user_filter,
            ScanHistory.created_at >= since,
        )
    ).scalars().all()
    activity = {}
    for created_at in activity_records:
        if created_at is None:
            continue
        day = created_at.date().isoformat()
        activity[day] = activity.get(day, 0) + 1
    scan_activity = []
    for offset in range(30):
        day = (now.date() - timedelta(days=29 - offset)).isoformat()
        scan_activity.append({"date": day, "count": activity.get(day, 0)})

    alert_candidates = db.scalars(
        select(ScanHistory)
        .where(user_filter)
        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
        .limit(100)
    ).all()
    alert_records = [
        record
        for record in alert_candidates
        if _classify_risk(record) in {"high", "medium"}
    ][:5]
    latest_alerts = []
    for record in alert_records:
        risk_score, risk_level = get_scan_risk_values(record)
        latest_alerts.append({
            "id": record.id,
            "scan_type": record.scan_type,
            "title": f"{record.scan_type.replace('_', ' ').title()} risk detected",
            "target": record.target,
            "risk_level": _classify_risk(
                SimpleNamespace(risk_level=risk_level, risk_score=risk_score)
            ).upper(),
            "risk_score": risk_score,
            "created_at": record.created_at.isoformat() if record.created_at else None,
        })

    return {
        "total_scans": int(total),
        "threats_detected": high + medium,
        "safe_scans": low,
        "high_risk_scans": high,
        "medium_risk_scans": medium,
        "low_risk_scans": low,
        "recent_scans": recent_scans,
        "risk_distribution": [
            {"level": "HIGH", "count": high},
            {"level": "MEDIUM", "count": medium},
            {"level": "LOW", "count": low},
        ],
        "scan_activity": scan_activity,
        "tool_wise_counts": tool_wise_counts,
        "latest_alerts": latest_alerts,
    }


@router.get("/analytics")
def dashboard_analytics(
    period: AnalyticsPeriod = "30d",
    timezone: AnalyticsTimezone = "UTC",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_dashboard_analytics(
        db,
        int(current_user.id),
        period,
        timezone_name=timezone,
    )


@router.get("/analytics/export")
def export_dashboard_analytics(
    period: AnalyticsPeriod = "30d",
    format: AnalyticsFormat = "csv",
    timezone: AnalyticsTimezone = "UTC",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    analytics = get_dashboard_analytics(
        db,
        int(current_user.id),
        period,
        timezone_name=timezone,
    )
    if format == "pdf":
        content = analytics_pdf(analytics)
        media_type = "application/pdf"
        extension = "pdf"
    else:
        content = analytics_csv(analytics)
        media_type = "text/csv; charset=utf-8"
        extension = "csv"
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="cybershield360-analytics-{period}.{extension}"'
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
