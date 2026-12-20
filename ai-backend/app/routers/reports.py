from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.scan_history import ScanHistory
from app.models.security_report import SecurityReport
from app.models.user import User
from app.security.auth import get_current_user
from app.security.pdf_reports import _risk_details, generate_security_report_pdf

router = APIRouter(prefix="/reports", tags=["Reports"])
MAX_PAGE_OFFSET = 100_000


def _report_response(
    report: SecurityReport,
    scan: ScanHistory | None = None,
) -> dict:
    if scan is not None:
        risk_score, risk_level = _risk_details(scan)
    else:
        risk_score, risk_level = report.risk_score, report.risk_level
    return {
        "id": report.id,
        "scan_history_id": report.scan_history_id,
        "scan_type": report.scan_type,
        "target": report.target,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "status": report.status,
        "created_at": report.created_at.isoformat() if report.created_at else None,
    }


@router.get("")
def list_reports(
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    limit: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    filters = [SecurityReport.user_id == current_user.id]
    total = db.scalar(select(func.count(SecurityReport.id)).where(*filters)) or 0
    reports = db.execute(
        select(SecurityReport, ScanHistory)
        .outerjoin(ScanHistory, ScanHistory.id == SecurityReport.scan_history_id)
        .where(*filters)
        .order_by(SecurityReport.created_at.desc(), SecurityReport.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "success": True,
        "count": len(reports),
        "total": int(total),
        "offset": offset,
        "limit": limit,
        "items": [
            _report_response(report, scan)
            for report, scan in reports
        ],
    }


@router.get("/{report_id}")
def get_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.scalar(
        select(SecurityReport).where(
            SecurityReport.id == report_id,
            SecurityReport.user_id == current_user.id,
        )
    )
    if report is None:
        raise HTTPException(status_code=404, detail="Security report not found.")
    scan = db.scalar(
        select(ScanHistory).where(
            ScanHistory.id == report.scan_history_id,
            ScanHistory.user_id == current_user.id,
        )
    )
    return {"success": True, "item": _report_response(report, scan)}


@router.post("/generate/{scan_id}", status_code=201)
def generate_report(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.scalar(
        select(ScanHistory).where(
            ScanHistory.id == scan_id,
            ScanHistory.user_id == current_user.id,
        )
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    if scan.status != "completed":
        raise HTTPException(status_code=409, detail="Report generation requires a completed scan.")

    existing = db.scalar(
        select(SecurityReport).where(
            SecurityReport.user_id == current_user.id,
            SecurityReport.scan_history_id == scan.id,
        )
    )
    if existing is not None:
        return {
            "success": True,
            "item": _report_response(existing, scan),
            "created": False,
        }

    risk_score, risk_level = _risk_details(scan)
    report = SecurityReport(
        user_id=int(current_user.id),
        scan_history_id=int(scan.id),
        scan_type=scan.scan_type,
        target=scan.target,
        risk_score=risk_score,
        risk_level=risk_level,
        status="completed",
    )
    db.add(report)
    try:
        db.flush()
        generate_security_report_pdf(scan, int(report.id))
        db.commit()
        db.refresh(report)
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail="Could not create the security report.") from exc
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail="PDF report generation failed.") from exc
    return {"success": True, "item": _report_response(report), "created": True}


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.scalar(
        select(SecurityReport).where(
            SecurityReport.id == report_id,
            SecurityReport.user_id == current_user.id,
        )
    )
    if report is None:
        raise HTTPException(status_code=404, detail="Security report not found.")
    scan = db.scalar(
        select(ScanHistory).where(
            ScanHistory.id == report.scan_history_id,
            ScanHistory.user_id == current_user.id,
        )
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Source scan record not found.")
    try:
        pdf_bytes = generate_security_report_pdf(scan, report.id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Could not generate the PDF download.") from exc
    filename = f"cybershield360-report-{report.id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
