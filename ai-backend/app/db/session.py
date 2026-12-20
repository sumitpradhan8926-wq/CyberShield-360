from __future__ import annotations

from collections.abc import Generator

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import SQLAlchemyError

from app.config import settings

DATABASE_STATUS = "configured" if settings.database_url else "not-configured"

engine = create_engine(settings.database_url, pool_pre_ping=True) if settings.database_url else None
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    expire_on_commit=False,
) if engine else None


def get_db() -> Generator:
    if SessionLocal is None:
        raise HTTPException(
            status_code=503,
            detail="Database is not configured. Set DATABASE_URL to enable account features.",
        )

    try:
        db = SessionLocal()
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database is temporarily unavailable.") from exc
    try:
        yield db
    finally:
        db.close()
