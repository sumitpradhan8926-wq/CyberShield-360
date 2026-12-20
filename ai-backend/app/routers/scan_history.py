from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from pydantic import BaseModel, ConfigDict, Field

from app.db.session import get_db
from app.models.scan_history import ScanHistory
from app.models.security_alert import SecurityAlert
from app.models.security_report import SecurityReport
from app.models.user import User
from app.security.auth import get_current_user
from app.security.scan_history_store import (
    get_scan_risk_values,
    save_scan,
    scan_persistence_metadata,
)

router = APIRouter(prefix="/history", tags=["Scan History"])
MAX_PAGE_OFFSET = 100_000


class HistoryRecordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_type: str = Field(..., pattern=r"^[a-z_]{1,32}$")
    target: str = Field(default="Password strength analysis", max_length=512)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_level: str | None = Field(default=None, max_length=32)
    result: dict = Field(default_factory=dict)


@router.post("/record")
def create_history_record(
    payload: HistoryRecordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.scan_type != "password":
        raise HTTPException(status_code=422, detail="Unsupported metadata scan type.")
    saved = save_scan(
        db,
        int(current_user.id),
        "password",
        payload.target,
        payload.risk_score,
        payload.risk_level,
        payload.result,
    )
    return {
        "success": True,
        "item": _history_response(saved.record),
        **scan_persistence_metadata(saved),
    }


def _history_response(record: ScanHistory) -> dict:
    risk_score, risk_level = get_scan_risk_values(record)
    return {
        "id": record.id,
        "scan_type": record.scan_type,
        "target": record.target,
        "status": record.status,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "result": record.result_json or {},
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


@router.get("")
def list_history(
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    limit: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    total = db.scalar(
        select(func.count(ScanHistory.id)).where(ScanHistory.user_id == current_user.id)
    ) or 0
    records = db.scalars(
        select(ScanHistory)
        .where(ScanHistory.user_id == current_user.id)
        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "success": True,
        "count": len(records),
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": [_history_response(record) for record in records],
    }


@router.get("/{scan_id}")
def get_history(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(ScanHistory).where(
            ScanHistory.id == scan_id,
            ScanHistory.user_id == current_user.id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    return {"success": True, "item": _history_response(record)}


@router.delete("/{scan_id}", status_code=status.HTTP_200_OK)
def delete_history(
    scan_id: int,
    delete_related: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(ScanHistory).where(
            ScanHistory.id == scan_id,
            ScanHistory.user_id == current_user.id,
        ).with_for_update()
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Scan history record not found.")

    related_alerts = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.scan_history_id == record.id
        )
    ) or 0
    related_reports = db.scalar(
        select(func.count(SecurityReport.id)).where(
            SecurityReport.scan_history_id == record.id
        )
    ) or 0
    other_owner_records = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.scan_history_id == record.id,
            SecurityAlert.user_id != current_user.id,
        )
    ) or 0
    other_owner_records += db.scalar(
        select(func.count(SecurityReport.id)).where(
            SecurityReport.scan_history_id == record.id,
            SecurityReport.user_id != current_user.id,
        )
    ) or 0
    if other_owner_records:
        raise HTTPException(
            status_code=409,
            detail="Linked records belong to another account and cannot be deleted.",
        )
    if (related_alerts or related_reports) and not delete_related:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "related_records_require_confirmation",
                "message": "Deleting this scan will also delete its linked alerts and reports.",
                "related_alerts": int(related_alerts),
                "related_reports": int(related_reports),
                "requires_confirmation": True,
            },
        )

    deleted_alerts = db.execute(
        delete(SecurityAlert).where(
            SecurityAlert.scan_history_id == record.id,
            SecurityAlert.user_id == current_user.id,
        )
    ).rowcount or 0
    deleted_reports = db.execute(
        delete(SecurityReport).where(
            SecurityReport.scan_history_id == record.id,
            SecurityReport.user_id == current_user.id,
        )
    ).rowcount or 0
    db.delete(record)
    db.commit()
    return {
        "success": True,
        "deleted": True,
        "scan_id": scan_id,
        "deleted_alerts": max(deleted_alerts, 0),
        "deleted_reports": max(deleted_reports, 0),
    }
