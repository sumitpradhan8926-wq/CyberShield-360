from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.security_alert import SecurityAlert
from app.models.scan_history import ScanHistory

logger = logging.getLogger("cybershield.persistence")


class AlertGenerationError(RuntimeError):
    """Raised when an alert cannot be safely persisted."""


def _rollback_safely(db: Session, scan_id: int, user_id: int) -> None:
    try:
        db.rollback()
    except SQLAlchemyError as exc:
        logger.error(
            "Security alert rollback failed scan_id=%s user_id=%s error_type=%s",
            scan_id,
            user_id,
            type(exc).__name__,
        )


def _find_existing_alert(db: Session, record: ScanHistory) -> SecurityAlert | None:
    return db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.scan_history_id == record.id,
            SecurityAlert.user_id == record.user_id,
        )
    )


TOOL_NAMES = {
    "phishing": "Phishing Detector",
    "website": "Website Security Checker",
    "file": "File Security Scanner",
    "ip_dns": "IP/DNS Scanner",
    "qr": "QR Scanner",
    "email_header": "Email Header Analyzer",
    "password": "Password Analyzer",
    "port": "Port Scanner",
    "ai": "AI Security Assistant",
}


def _safe_text(value: str | None, fallback: str, limit: int) -> str:
    if not isinstance(value, str):
        return fallback
    text = " ".join(value.strip().split())
    return (text[:limit] if text else fallback)


def determine_severity(record: ScanHistory) -> str:
    level = str(record.risk_level or "").upper()
    if level in {"CRITICAL"}:
        return "Critical"
    if level == "HIGH":
        return "High"
    if level == "MEDIUM":
        return "Medium"
    if level in {"LOW", "SAFE"}:
        return "Low"
    if level in {"WEAK", "MEDIUM"}:
        return "Medium"
    if level == "STRONG":
        return "Low"
    if level in {"GUIDANCE", "INFO"}:
        return "Info"
    if record.risk_score is not None:
        if record.risk_score >= 90:
            return "Critical"
        if record.risk_score >= 70:
            return "High"
        if record.risk_score >= 40:
            return "Medium"
        if record.risk_score > 0:
            return "Low"
    return "Info"


def generate_alert_from_scan(db: Session, record: ScanHistory) -> SecurityAlert | None:
    if record.id is None:
        raise AlertGenerationError("An alert requires a persisted scan record.")

    try:
        existing = _find_existing_alert(db, record)
    except SQLAlchemyError as exc:
        _rollback_safely(db, record.id, record.user_id)
        logger.error(
            "Security alert lookup failed scan_id=%s user_id=%s error_type=%s",
            record.id,
            record.user_id,
            type(exc).__name__,
        )
        raise AlertGenerationError("The security alert could not be generated.") from None
    if existing is not None:
        return existing

    tool_name = TOOL_NAMES.get(record.scan_type, record.scan_type.replace("_", " ").title())
    severity = determine_severity(record)
    level = str(record.risk_level or "").lower()
    if severity == "Info":
        description = "Scan completed and produced security guidance."
    elif severity == "Low":
        description = f"{tool_name} completed with a low-risk result."
    elif severity == "Medium":
        description = f"{tool_name} found indicators that require review."
    elif severity == "High":
        description = f"{tool_name} found high-risk security indicators."
    else:
        description = f"{tool_name} found critical security indicators."

    if record.risk_score is not None:
        description = f"{description} Risk score: {record.risk_score}/100."

    title = f"{tool_name}: {severity} severity {level or 'result'}"
    alert = SecurityAlert(
        user_id=int(record.user_id),
        scan_history_id=int(record.id),
        title=_safe_text(title, f"{tool_name} scan result", 128),
        description=_safe_text(description, "A security scan result requires attention.", 512),
        source_tool=record.scan_type,
        target=_safe_text(record.target, tool_name, 512),
        severity=severity,
        status="Unread",
    )
    try:
        db.add(alert)
        db.commit()
    except IntegrityError as exc:
        _rollback_safely(db, record.id, record.user_id)
        try:
            existing = _find_existing_alert(db, record)
        except SQLAlchemyError as lookup_error:
            _rollback_safely(db, record.id, record.user_id)
            logger.error(
                "Security alert duplicate resolution failed scan_id=%s user_id=%s error_type=%s lookup_error_type=%s",
                record.id,
                record.user_id,
                type(exc).__name__,
                type(lookup_error).__name__,
            )
            raise AlertGenerationError(
                "The security alert could not be generated."
            ) from None
        if existing is not None:
            return existing
        logger.error(
            "Security alert persistence failed scan_id=%s user_id=%s error_type=%s",
            record.id,
            record.user_id,
            type(exc).__name__,
        )
        raise AlertGenerationError("The security alert could not be generated.") from None
    except SQLAlchemyError as exc:
        _rollback_safely(db, record.id, record.user_id)
        try:
            existing = _find_existing_alert(db, record)
        except SQLAlchemyError as lookup_error:
            _rollback_safely(db, record.id, record.user_id)
            logger.error(
                "Security alert persistence outcome is unresolved scan_id=%s user_id=%s error_type=%s lookup_error_type=%s",
                record.id,
                record.user_id,
                type(exc).__name__,
                type(lookup_error).__name__,
            )
            raise AlertGenerationError(
                "The security alert could not be generated."
            ) from None
        if existing is not None:
            return existing
        logger.error(
            "Security alert persistence failed scan_id=%s user_id=%s error_type=%s",
            record.id,
            record.user_id,
            type(exc).__name__,
        )
        raise AlertGenerationError("The security alert could not be generated.") from None

    try:
        db.refresh(alert)
    except SQLAlchemyError as exc:
        logger.error(
            "Persisted security alert refresh failed scan_id=%s user_id=%s error_type=%s",
            record.id,
            record.user_id,
            type(exc).__name__,
        )
    return alert
