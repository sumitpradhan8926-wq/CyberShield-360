from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.security_alert import SecurityAlert
from app.models.user import User
from app.security.auth import get_current_user

router = APIRouter(prefix="/alerts", tags=["Alerts"])
MAX_PAGE_OFFSET = 100_000

SeverityFilter = Literal["Critical", "High", "Medium", "Low", "Info"]
StatusFilter = Literal["Unread", "Read", "Resolved"]


def _response(alert: SecurityAlert) -> dict:
    return {
        "id": alert.id,
        "title": alert.title,
        "description": alert.description,
        "source_tool": alert.source_tool,
        "target": alert.target,
        "severity": alert.severity,
        "status": alert.status,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
    }


@router.get("/unread-count")
def unread_count(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    count = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.user_id == current_user.id,
            SecurityAlert.status == "Unread",
        )
    ) or 0
    return {"count": int(count)}


@router.get("")
def list_alerts(
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    limit: int = Query(default=20, ge=1, le=100),
    severity: SeverityFilter | None = None,
    status: StatusFilter | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    filters = [SecurityAlert.user_id == current_user.id]
    if severity is not None:
        filters.append(SecurityAlert.severity == severity)
    if status is not None:
        filters.append(SecurityAlert.status == status)

    total = db.scalar(
        select(func.count(SecurityAlert.id)).where(*filters)
    ) or 0
    alerts = db.scalars(
        select(SecurityAlert)
        .where(*filters)
        .order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "success": True,
        "count": len(alerts),
        "total": int(total),
        "offset": offset,
        "limit": limit,
        "items": [_response(alert) for alert in alerts],
    }


@router.get("/{alert_id}")
def get_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.id == alert_id,
            SecurityAlert.user_id == current_user.id,
        )
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    return {"success": True, "item": _response(alert)}


@router.patch("/{alert_id}/read")
def mark_alert_read(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.id == alert_id,
            SecurityAlert.user_id == current_user.id,
        )
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    if alert.status == "Unread":
        alert.status = "Read"
        db.commit()
        db.refresh(alert)
    return {"success": True, "item": _response(alert)}


@router.patch("/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.id == alert_id,
            SecurityAlert.user_id == current_user.id,
        )
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    if alert.status != "Resolved":
        alert.status = "Resolved"
        alert.resolved_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(alert)
    return {"success": True, "item": _response(alert)}


@router.delete("/{alert_id}")
def delete_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.id == alert_id,
            SecurityAlert.user_id == current_user.id,
        )
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    db.delete(alert)
    db.commit()
    return {"success": True, "deleted": True, "alert_id": alert_id}
