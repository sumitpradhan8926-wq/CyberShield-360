from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.request_limits import RequestBodySizeLimitMiddleware
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.upload_limits import UploadRequestSizeLimitMiddleware
from app.db.session import DATABASE_STATUS
from app.routers import ai, alerts, auth, dashboard, reports, scan_history, scanners, users

configure_logging()

production = settings.env.strip().lower() in {"prod", "production"}
app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="Unified CyberShield 360 API for cybersecurity scanning, AI guidance, and audit history.",
    docs_url=None if production else "/docs",
    redoc_url=None if production else "/redoc",
    openapi_url=None if production else "/openapi.json",
)

app.add_middleware(
    UploadRequestSizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/file",
    max_request_bytes=settings.max_file_upload_bytes + 64 * 1024,
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/phishing",
    max_request_bytes=16 * 1024,
    error_message="Phishing scan request exceeds the maximum request size.",
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/email/header",
    max_request_bytes=256 * 1024,
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/password",
    max_request_bytes=32 * 1024,
    error_message="Password analysis request exceeds the maximum request size.",
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/port",
    max_request_bytes=16 * 1024,
    error_message="Port scan request exceeds the maximum request size.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SecurityHeadersMiddleware)

register_exception_handlers(app)


@app.get("/")
async def root():
    return {
        "status": "ok",
        "message": "CyberShield 360 API is running.",
        "database_status": DATABASE_STATUS,
    }


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "environment": settings.env,
        "database_status": DATABASE_STATUS,
        "frontend_origin": settings.frontend_origin,
    }


@app.get(f"{settings.api_prefix}/health")
async def health_check_v1():
    return {
        "status": "ok",
        "environment": settings.env,
        "database_status": DATABASE_STATUS,
        "frontend_origin": settings.frontend_origin,
    }


app.include_router(auth.router, prefix=settings.api_prefix)
app.include_router(users.router, prefix=settings.api_prefix)
app.include_router(ai.router, prefix=settings.api_prefix)
app.include_router(scanners.router, prefix=settings.api_prefix)
app.include_router(scan_history.router, prefix=settings.api_prefix)
app.include_router(dashboard.router, prefix=settings.api_prefix)
app.include_router(alerts.router, prefix=settings.api_prefix)
app.include_router(reports.router, prefix=settings.api_prefix)
