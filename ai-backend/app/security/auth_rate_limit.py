from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from math import ceil
from threading import Lock
from time import monotonic

from fastapi import HTTPException, Request, status
from sqlalchemy import case, delete
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.models.auth_rate_limit import AuthRateLimitBucket

logger = logging.getLogger("cybershield.rate_limit")
_CLEANUP_INTERVAL_SECONDS = 30
_cleanup_lock = Lock()
_next_cleanup = 0.0


def _bucket_key(scope: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{scope}:{digest}"


def _request_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _raise_rate_limited(retry_after: int) -> None:
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many attempts. Please try again later.",
        headers={"Retry-After": str(max(1, retry_after))},
    )


def _insert_for_dialect(db: Session):
    get_bind = getattr(db, "get_bind", None)
    if not callable(get_bind):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting is temporarily unavailable.",
        )
    dialect = get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting is unavailable for this database.",
        )
    return insert


def _cleanup_expired(db: Session, now: datetime, window_seconds: int) -> None:
    global _next_cleanup
    monotonic_now = monotonic()
    if monotonic_now < _next_cleanup:
        return
    with _cleanup_lock:
        if monotonic_now < _next_cleanup:
            return
        db.execute(
            delete(AuthRateLimitBucket).where(
                AuthRateLimitBucket.window_started_at
                < now - timedelta(seconds=window_seconds)
            )
        )
        _next_cleanup = monotonic_now + _CLEANUP_INTERVAL_SECONDS


def _upsert_attempt(
    db: Session,
    insert,
    key: str,
    limit: int,
    window_seconds: int,
    now: datetime,
) -> int:
    table = AuthRateLimitBucket.__table__
    cutoff = now - timedelta(seconds=window_seconds)
    expired = table.c.window_started_at <= cutoff
    statement = insert(table).values(
        bucket_key=key,
        attempts=1,
        window_started_at=now,
    )
    statement = statement.on_conflict_do_update(
        index_elements=[table.c.bucket_key],
        set_={
            "attempts": case((expired, 1), else_=table.c.attempts + 1),
            "window_started_at": case(
                (expired, now),
                else_=table.c.window_started_at,
            ),
        },
    )
    row = db.execute(
        statement.returning(table.c.attempts, table.c.window_started_at)
    ).one()
    started_at = row.window_started_at
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    if row.attempts <= limit:
        return 0
    retry_after = ceil(
        (started_at + timedelta(seconds=window_seconds) - now).total_seconds()
    )
    return max(1, retry_after)


def _enforce(
    db: Session,
    bucket_limits: list[tuple[str, int]],
    window_seconds: int,
) -> None:
    now = utcnow()
    try:
        insert = _insert_for_dialect(db)
        _cleanup_expired(
            db,
            now,
            max(
                settings.login_rate_window_seconds,
                settings.registration_rate_window_seconds,
                settings.file_scan_rate_window_seconds,
            ),
        )
        retry_after = 0
        for key, limit in bucket_limits:
            retry_after = max(
                retry_after,
                _upsert_attempt(db, insert, key, limit, window_seconds, now),
            )
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error(
            "Rate-limit persistence failed error_type=%s db_error=%s",
            type(exc).__name__,
            str(getattr(exc, "orig", "Unknown database error"))[:500],
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting is temporarily unavailable.",
        ) from None
    if retry_after:
        _raise_rate_limited(retry_after)


def enforce_login_rate_limit(
    request: Request,
    identifier: str,
    db: Session,
) -> None:
    ip = _request_ip(request)
    buckets = [
        (_bucket_key("login-ip", ip), settings.login_rate_limit),
        (
            _bucket_key("login-identifier", identifier.strip().lower()),
            settings.login_identifier_rate_limit,
        ),
    ]
    _enforce(db, buckets, settings.login_rate_window_seconds)


def enforce_registration_rate_limit(
    request: Request,
    username: str,
    email: str,
    db: Session,
) -> None:
    ip = _request_ip(request)
    buckets = [
        ("registration-global", settings.registration_global_rate_limit),
        (_bucket_key("registration-ip", ip), settings.registration_rate_limit),
        (
            _bucket_key("registration-username", username.strip().lower()),
            settings.registration_identifier_rate_limit,
        ),
        (
            _bucket_key("registration-email", email.strip().lower()),
            settings.registration_identifier_rate_limit,
        ),
    ]
    _enforce(db, buckets, settings.registration_rate_window_seconds)


def enforce_file_scan_rate_limit(db: Session, user_id: int) -> None:
    _enforce(
        db,
        [
            (_bucket_key("file-scan-user", str(user_id)), settings.file_scan_rate_limit),
        ],
        settings.file_scan_rate_window_seconds,
    )


def reset_auth_rate_limits() -> None:
    global _next_cleanup
    _next_cleanup = 0.0
