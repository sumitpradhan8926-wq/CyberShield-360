from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.models.user import RefreshSession, User
from app.security.auth import (
    _DUMMY_PASSWORD_HASH,
    create_access_token,
    create_refresh_token,
    enforce_login_rate_limit,
    enforce_registration_rate_limit,
    hash_password,
    hash_refresh_token,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    email: EmailStr
    password: str = Field(..., min_length=12, max_length=128)

    @field_validator("username", mode="before")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value


class LoginRequest(BaseModel):
    username_or_email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("username_or_email", mode="before")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=32, max_length=256)


class LogoutRequest(BaseModel):
    refresh_token: str = Field(..., min_length=32, max_length=256)


def _token_response(db: Session, user: User) -> dict:
    access_token, access_expires_at = create_access_token(user)
    refresh_token, refresh_expires_at = create_refresh_token()
    db.add(
        RefreshSession(
            user_id=user.id,
            token_hash=hash_refresh_token(refresh_token),
            expires_at=refresh_expires_at,
        )
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": settings.jwt_expiration_minutes * 60,
        "refresh_token": refresh_token,
        "refresh_expires_at": refresh_expires_at,
        "user": {"id": user.id, "username": user.username, "email": user.email, "role": user.role},
    }


def _database_unavailable(exc: SQLAlchemyError) -> HTTPException:
    return HTTPException(status_code=503, detail="Database is temporarily unavailable.")


def _registration_response() -> dict:
    return {
        "success": True,
        "message": "Registration request processed. Sign in if you have an account.",
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    enforce_registration_rate_limit(
        request,
        username=payload.username,
        email=str(payload.email),
        db=db,
    )
    try:
        existing = db.scalar(
            select(User.id).where(or_(User.username == payload.username, User.email == str(payload.email)))
        )
        if existing is not None:
            return _registration_response()
        user = User(
            username=payload.username,
            email=str(payload.email),
            password_hash=hash_password(payload.password),
            role="user",
        )
        db.add(user)
        db.commit()
        return _registration_response()
    except IntegrityError as exc:
        db.rollback()
        try:
            existing = db.scalar(
                select(User.id).where(
                    or_(
                        User.username == payload.username,
                        User.email == str(payload.email),
                    )
                )
            )
        except SQLAlchemyError as query_error:
            db.rollback()
            raise _database_unavailable(query_error) from query_error
        if existing is not None:
            return _registration_response()
        raise _database_unavailable(exc) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        raise _database_unavailable(exc) from exc


@router.post("/login")
def login_user(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    enforce_login_rate_limit(request, payload.username_or_email, db)
    try:
        user = db.scalar(
            select(User).where(
                or_(User.username == payload.username_or_email, User.email == payload.username_or_email)
            )
        )
        password_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
        password_valid = verify_password(password_hash, payload.password)
        if user is None or not password_valid or not user.is_active:
            raise HTTPException(status_code=401, detail="Invalid credentials.")
        response = _token_response(db, user)
        db.commit()
        return {"success": True, **response}
    except SQLAlchemyError as exc:
        db.rollback()
        raise _database_unavailable(exc) from exc


@router.post("/refresh")
def refresh_access_token(payload: RefreshRequest, db: Session = Depends(get_db)):
    try:
        old_session = db.scalar(
            select(RefreshSession)
            .where(RefreshSession.token_hash == hash_refresh_token(payload.refresh_token))
            .with_for_update()
        )
        now = datetime.now(timezone.utc)
        expires_at = old_session.expires_at if old_session else None
        if expires_at is not None and expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if old_session is None or old_session.revoked_at is not None or expires_at <= now:
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token.")
        user = db.get(User, old_session.user_id)
        if user is None or not user.is_active:
            old_session.revoked_at = now
            db.commit()
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token.")
        old_session.revoked_at = now
        response = _token_response(db, user)
        db.commit()
        return {"success": True, **response}
    except SQLAlchemyError as exc:
        db.rollback()
        raise _database_unavailable(exc) from exc


@router.post("/logout")
def logout_user(payload: LogoutRequest, db: Session = Depends(get_db)):
    try:
        session = db.scalar(
            select(RefreshSession).where(RefreshSession.token_hash == hash_refresh_token(payload.refresh_token))
        )
        if session is not None and session.revoked_at is None:
            session.revoked_at = datetime.now(timezone.utc)
            db.commit()
        return {"success": True, "message": "Refresh session revoked. Existing access tokens expire naturally."}
    except SQLAlchemyError as exc:
        db.rollback()
        raise _database_unavailable(exc) from exc
