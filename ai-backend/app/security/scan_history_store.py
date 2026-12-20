from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

from sqlalchemy import delete, exists, select, update
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from app.models.scan_history import ScanHistory
from app.models.security_alert import SecurityAlert
from app.models.security_report import SecurityReport
from app.config import settings

logger = logging.getLogger("cybershield.persistence")

MAX_STORED_RESULT_BYTES = 16 * 1024
MAX_STORED_TARGET_LENGTH = 512

_SECRET_PATTERNS = (
    (
        re.compile(
            r"(?i)\b((?:GEMINI_API_KEY|JWT_SECRET_KEY|DATABASE_URL|API_KEY|"
            r"ACCESS_TOKEN|REFRESH_TOKEN|PASSWORD|SECRET|TOKEN|AUTHORIZATION|"
            r"CREDENTIAL|CLIENT_SECRET|PRIVATE_KEY|PASSPHRASE|SESSION|COOKIE)"
            r"\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^&\s,;]+)"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)([?&][^=&#]*(?:password|pass|token|secret|api[_-]?key|"
            r"authorization|auth|credential|signature|session|jwt|code)"
            r"[^=&#]*=)[^&#\s]*"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)(https?://)[^/@\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"), "[REDACTED]"),
    (re.compile(r"(?i)\bAIza[A-Za-z0-9_-]{20,}"), "[REDACTED]"),
    (re.compile(r"(?i)\bnonce-[A-Za-z0-9+/_=-]{8,}"), "[REDACTED]"),
)


class ScanHistoryPersistenceError(RuntimeError):
    """Raised when a completed scan cannot be committed to scan history."""


def _is_sensitive_key(value: str) -> bool:
    key = value.lower()
    parts = set(re.split(r"[^a-z0-9]+", key))
    compact_key = re.sub(r"[^a-z0-9]", "", key)
    return bool(
        parts
        & {
            "password",
            "passphrase",
            "token",
            "secret",
            "authorization",
            "credential",
            "signature",
            "session",
            "jwt",
            "cookie",
        }
    ) or compact_key in {"apikey", "privatekey"}


@dataclass(frozen=True)
class ScanSaveResult:
    record: ScanHistory
    alert_persisted: bool


def scan_persistence_metadata(saved: ScanSaveResult) -> dict[str, object]:
    metadata: dict[str, object] = {
        "history_persisted": True,
        "alert_persisted": saved.alert_persisted,
    }
    if not saved.alert_persisted:
        metadata["persistence_warning"] = (
            "The scan was saved, but its security alert could not be generated."
        )
    return metadata


def get_scan_risk_values(record: ScanHistory) -> tuple[int | None, str | None]:
    result = record.result_json if isinstance(record.result_json, dict) else {}
    analysis = result.get("security_analysis")
    analysis = analysis if isinstance(analysis, dict) else {}

    score = record.risk_score
    if type(score) is not int or not 0 <= score <= 100:
        score = result.get("risk_score")
    if type(score) is not int or not 0 <= score <= 100:
        score = analysis.get("risk_score")
    if type(score) is not int or not 0 <= score <= 100:
        score = None

    valid_levels = {
        "CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE", "INFO", "GUIDANCE",
        "WEAK", "STRONG",
    }
    level = str(record.risk_level or "").strip().upper()
    if level not in valid_levels:
        level = str(result.get("risk_level") or "").strip().upper()
    if level not in valid_levels:
        level = str(analysis.get("risk_level") or "").strip().upper()
    if level not in valid_levels:
        level = None
    return score, level


def _safe_target(value: str | None, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    target = value.strip()
    if not target:
        return fallback
    return _sanitize_text(target)[:MAX_STORED_TARGET_LENGTH]


def _sanitize_text(value: str) -> str:
    text = value[:2000]
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _sanitize_result(value):
    if isinstance(value, dict):
        sanitized = {
            str(key)[:64]: _sanitize_result(item)
            for key, item in value.items()
            if not _is_sensitive_key(str(key))
        }
        return sanitized
    if isinstance(value, list):
        return [_sanitize_result(item) for item in value[:100]]
    if isinstance(value, str):
        return _sanitize_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:2000]


def prune_scan_history(db: Session, user_id: int) -> int:
    if not settings.scan_history_retention_enabled:
        return 0

    recent_ids = (
        select(ScanHistory.id)
        .where(ScanHistory.user_id == user_id)
        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
        .limit(settings.max_scan_history)
    )
    eligible_ids = (
        select(ScanHistory.id)
        .where(
            ScanHistory.user_id == user_id,
            ScanHistory.id.not_in(recent_ids),
            ~exists().where(SecurityReport.scan_history_id == ScanHistory.id),
            ~exists().where(
                SecurityAlert.scan_history_id == ScanHistory.id,
                SecurityAlert.user_id != user_id,
            ),
        )
    )
    detached_alerts = db.execute(
        update(SecurityAlert)
        .where(
            SecurityAlert.user_id == user_id,
            SecurityAlert.scan_history_id.in_(eligible_ids),
        )
        .values(scan_history_id=None)
        .execution_options(synchronize_session=False)
    ).rowcount or 0
    result = db.execute(
        delete(ScanHistory)
        .where(
            ScanHistory.user_id == user_id,
            ScanHistory.id.in_(eligible_ids),
        )
        .execution_options(synchronize_session=False)
    )
    deleted_count = max(result.rowcount or 0, 0)
    if deleted_count:
        logger.info(
            "Scan history retention pruned user_id=%s deleted_count=%s detached_alerts=%s keep_limit=%s",
            user_id,
            deleted_count,
            max(detached_alerts, 0),
            settings.max_scan_history,
        )
    return deleted_count


def save_scan(
    db: Session,
    user_id: int,
    scan_type: str,
    target: str | None,
    risk_score,
    risk_level,
    result,
    status: str = "completed",
) -> ScanSaveResult:
    allowed_types = {
        "phishing",
        "website",
        "file",
        "ip_dns",
        "qr",
        "email_header",
        "password",
        "port",
        "ai",
    }
    if scan_type not in allowed_types:
        raise ValueError("Unsupported scan type.")
    if not all(
        callable(getattr(db, method, None))
        for method in ("add", "commit", "refresh", "rollback", "flush", "execute")
    ):
        logger.error(
            "Scan history persistence unavailable user_id=%s scan_type=%s error_type=InvalidSession",
            user_id,
            scan_type,
        )
        raise ScanHistoryPersistenceError(
            "The scan completed, but its result could not be saved to history."
        )

    score = risk_score if type(risk_score) is int and 0 <= risk_score <= 100 else None
    level = str(risk_level).upper()[:32] if risk_level is not None else None
    sanitized = _sanitize_result(result)
    serialized = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
    if len(serialized.encode("utf-8")) > MAX_STORED_RESULT_BYTES:
        serialized = serialized.encode("utf-8")[:MAX_STORED_RESULT_BYTES].decode(
            "utf-8",
            errors="ignore",
        )
        try:
            sanitized = json.loads(serialized)
        except json.JSONDecodeError:
            sanitized = {"truncated": True}

    record = ScanHistory(
        user_id=user_id,
        scan_type=scan_type,
        target=_safe_target(target, scan_type.replace("_", " ").title()),
        status=status[:32],
        risk_score=score,
        risk_level=level,
        result_json=sanitized,
    )
    try:
        db.add(record)
        db.flush()
        prune_scan_history(db, user_id)
        db.commit()
    except SQLAlchemyError as exc:
        try:
            db.rollback()
        except SQLAlchemyError as rollback_error:
            logger.error(
                "Scan history rollback failed user_id=%s scan_type=%s error_type=%s",
                user_id,
                scan_type,
                type(rollback_error).__name__,
            )
        logger.error(
            "Scan history persistence failed user_id=%s scan_type=%s error_type=%s",
            user_id,
            scan_type,
            type(exc).__name__,
        )
        raise ScanHistoryPersistenceError(
            "The scan completed, but its result could not be saved to history."
        ) from None

    try:
        db.refresh(record)
    except SQLAlchemyError as exc:
        logger.error(
            "Persisted scan refresh failed user_id=%s scan_id=%s error_type=%s",
            user_id,
            record.id,
            type(exc).__name__,
        )
        return ScanSaveResult(record=record, alert_persisted=False)

    from app.security.alert_store import AlertGenerationError, generate_alert_from_scan

    try:
        generate_alert_from_scan(db, record)
    except AlertGenerationError:
        return ScanSaveResult(record=record, alert_persisted=False)
    return ScanSaveResult(record=record, alert_persisted=True)
