from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator
from starlette.responses import JSONResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.models.user import User
from app.security.auth import get_current_user, get_optional_current_user
from app.security.file_scan import analyze_uploaded_file
from app.security.auth_rate_limit import enforce_file_scan_rate_limit
from app.security.file_scan_limits import (
    FileScanConcurrencyLimitExceeded,
    acquire_file_scan_slot,
    release_file_scan_slot,
)
from app.security.email_header_scan import (
    EMAIL_HEADER_MAX_LENGTH,
    EmailHeaderRateLimitExceeded,
    InvalidEmailHeader,
    analyze_email_header,
    enforce_email_header_rate_limit,
)
from app.security.ip_dns_scan import (
    DNSConfigurationError,
    DNS_TOTAL_TIMEOUT_SECONDS,
    IPDNSRateLimitExceeded,
    InvalidLookupTarget,
    analyze_ip_dns,
    enforce_ip_dns_rate_limit,
)
from app.security.passwords import (
    PASSWORD_MAX_LENGTH,
    InvalidPasswordInput,
    PasswordRateLimitExceeded,
    analyze_password,
    enforce_password_rate_limit,
)
from app.security.port_scan import (
    PORT_SCAN_PER_PORT_TIMEOUT_SECONDS,
    PORT_SCAN_TOTAL_TIMEOUT_SECONDS,
    InvalidPortList,
    InvalidPortScanTarget,
    PortScanConcurrencyLimitExceeded,
    PortScanDeadlineExceeded,
    PortScanRateLimitExceeded,
    PortScanResolutionError,
    UnauthorizedPortScanTarget,
    UnsafePortScanTarget,
    enforce_port_scan_rate_limit,
    normalize_target,
    scan_ports,
)
from app.security.qr_scan import (
    InvalidQRContent,
    QRRateLimitExceeded,
    analyze_qr_content,
    enforce_qr_rate_limit,
)
from app.security.website_scan import (
    TOTAL_TIMEOUT_SECONDS,
    UnsafeWebsiteTarget,
    WebsiteScanError,
    analyze_website,
    DNSResolutionError,
    DNSResolutionTimeout,
    ConnectionTimeout,
    HTTPTimeout,
    TLSConnectionError,
)
from app.security.website_scan_limits import (
    WebsiteScanConcurrencyLimitExceeded,
    WebsiteScanRateLimitExceeded,
    acquire_website_scan_slot,
    enforce_website_scan_rate_limit,
    release_website_scan_slot,
)
from app.security.scan_history_store import save_scan, scan_persistence_metadata

# The shared detector lives at the workspace root, outside the backend package.
_workspace_root = Path(__file__).resolve().parents[3]
if str(_workspace_root) not in sys.path:
    sys.path.insert(0, str(_workspace_root))

from phishing_detector import analyze_url

router = APIRouter(prefix="/scans", tags=["Scanners"])


class PhishingRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class WebsiteRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class DomainRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)


class EmailHeaderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_header: StrictStr = Field(
        ...,
        min_length=1,
        max_length=EMAIL_HEADER_MAX_LENGTH,
    )


class PasswordAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: StrictStr = Field(..., min_length=1, max_length=PASSWORD_MAX_LENGTH)


class QRRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)


class PortScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: StrictStr = Field(..., min_length=1, max_length=253)
    ports: list[StrictInt] = Field(..., min_length=1, max_length=100)
    timeout: float = Field(
        default=1.0,
        gt=0,
        le=PORT_SCAN_PER_PORT_TIMEOUT_SECONDS,
    )

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        normalize_target(value)
        return value

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, value: list[int]) -> list[int]:
        if any(not 1 <= port <= 65535 for port in value):
            raise ValueError("Every port must be an integer from 1 to 65535.")
        if len(set(value)) != len(value):
            raise ValueError("Duplicate ports are not allowed.")
        return value


@router.post("/phishing")
async def phishing_scan(
    payload: PhishingRequest,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    try:
        result = analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    saved = None
    if current_user is not None:
        saved = save_scan(
            db,
            int(current_user.id),
            "phishing",
            payload.url,
            result.get("risk_score"),
            result.get("risk_level"),
            result,
        )

    response = {
        "success": True,
        "status": "completed",
        "type": "phishing",
        "payload": {"url": payload.url},
        "result": result,
    }
    if saved is not None:
        response.update(scan_persistence_metadata(saved))
    return response


@router.post("/website")
async def website_scan(
    payload: WebsiteRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        enforce_website_scan_rate_limit(int(current_user.id))
    except WebsiteScanRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={
                "success": False,
                "error": "rate_limited",
                "message": str(exc),
            },
            headers={"Cache-Control": "no-store", "Retry-After": str(exc.retry_after)},
        )

    try:
        acquire_website_scan_slot()
    except WebsiteScanConcurrencyLimitExceeded as exc:
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "error": "scanner_busy",
                "message": str(exc),
            },
            headers={"Cache-Control": "no-store", "Retry-After": "1"},
        )

    try:
        try:
            result = await asyncio.wait_for(
                analyze_website(payload.url),
                timeout=TOTAL_TIMEOUT_SECONDS,
            )
        except UnsafeWebsiteTarget as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "error": "unsafe_target",
                    "message": str(exc),
                    "detail": str(exc),
                },
            )
        except asyncio.TimeoutError as exc:
            raise HTTPException(
                status_code=504,
                detail={
                    "code": "overall_timeout",
                    "message": "Website analysis exceeded the overall scan deadline.",
                },
            ) from exc
        except (DNSResolutionTimeout, DNSResolutionError) as exc:
            status_code = 504 if isinstance(exc, DNSResolutionTimeout) else 502
            raise HTTPException(
                status_code=status_code,
                detail={"code": exc.error_code, "message": str(exc)},
            ) from exc
        except (ConnectionTimeout, HTTPTimeout, TLSConnectionError) as exc:
            status_code = 504 if isinstance(exc, (ConnectionTimeout, HTTPTimeout)) else 502
            raise HTTPException(
                status_code=status_code,
                detail={"code": exc.error_code, "message": str(exc)},
            ) from exc
        except WebsiteScanError as exc:
            raise HTTPException(
                status_code=502,
                detail={"code": exc.error_code, "message": str(exc)},
            ) from exc
    finally:
        release_website_scan_slot()

    saved = save_scan(
        db,
        int(current_user.id),
        "website",
        payload.url,
        result.get("risk_score"),
        result.get("risk_level"),
        result,
    )

    response = {
        "success": True,
        "status": "completed",
        "type": "website",
        "payload": {"url": payload.url},
        "result": result,
        **scan_persistence_metadata(saved),
    }
    return response


@router.post("/file", dependencies=[Depends(get_current_user)])
async def file_scan(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    enforce_file_scan_rate_limit(db, int(current_user.id))
    try:
        await acquire_file_scan_slot()
    except FileScanConcurrencyLimitExceeded:
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "error": "scanner_busy",
                "message": "File scanner is at capacity. Please retry shortly.",
            },
            headers={"Cache-Control": "no-store", "Retry-After": "1"},
        )
    try:
        result = await analyze_uploaded_file(file, settings.max_file_upload_bytes)
    finally:
        release_file_scan_slot()
    saved = save_scan(
        db,
        int(current_user.id),
        "file",
        result["file"]["file_name"],
        result.get("risk_score"),
        result.get("risk_level"),
        result,
    )
    return {
        "success": True,
        "status": "completed",
        "type": "file",
        "payload": {
            "file_name": result["file"]["file_name"],
            "file_size": result["file"]["size_bytes"],
            "mime_type": result["file"]["declared_mime_type"],
        },
        "result": result,
        **scan_persistence_metadata(saved),
    }


@router.post("/ip-dns")
async def ip_dns_scan(
    payload: DomainRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        enforce_ip_dns_rate_limit(int(current_user.id))
    except IPDNSRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={"detail": str(exc)},
            headers={"Retry-After": str(exc.retry_after)},
        )

    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(analyze_ip_dns, payload.domain),
            timeout=DNS_TOTAL_TIMEOUT_SECONDS + 1,
        )
    except InvalidLookupTarget as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=504,
            detail="DNS lookup exceeded its total time limit.",
        ) from exc
    except DNSConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    saved = save_scan(
        db,
        int(current_user.id),
        "ip_dns",
        payload.domain,
        result.get("risk_score"),
        result.get("risk_level"),
        result,
    )

    return {
        "success": True,
        "status": result["lookup_status"],
        "type": "ip_dns",
        "payload": {"target": result["query"]},
        "result": result,
        **scan_persistence_metadata(saved),
    }


@router.post("/email/header")
async def email_header_scan(
    payload: EmailHeaderRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        enforce_email_header_rate_limit(int(current_user.id))
    except EmailHeaderRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={"success": False, "error": str(exc)},
            headers={"Retry-After": str(exc.retry_after)},
        )

    try:
        result = analyze_email_header(
            payload.raw_header,
            settings.trusted_email_authserv_ids,
        )
    except InvalidEmailHeader as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    saved = save_scan(
        db,
        int(current_user.id),
        "email_header",
        "Email header",
        result.get("risk_score"),
        result.get("risk_level"),
        result,
    )

    return {
        "success": True,
        "status": "completed",
        "type": "email_header",
        "payload": {"raw_header_length": len(payload.raw_header)},
        "result": result,
        **scan_persistence_metadata(saved),
    }


@router.post("/password")
async def password_scan(
    payload: PasswordAnalysisRequest,
    response: Response,
    current_user: User = Depends(get_current_user),
):
    response.headers["Cache-Control"] = "no-store"

    try:
        enforce_password_rate_limit(int(current_user.id))
    except PasswordRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={"success": False, "error": str(exc)},
            headers={
                "Cache-Control": "no-store",
                "Retry-After": str(exc.retry_after),
            },
        )

    try:
        result = analyze_password(payload.password)
    except InvalidPasswordInput as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return {
        "success": True,
        "status": "completed",
        "type": "password",
        "payload": {"password_length": len(payload.password)},
        "result": result,
    }


@router.post("/qr")
async def qr_scan(
    payload: QRRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        enforce_qr_rate_limit(int(current_user.id))
    except QRRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={"detail": str(exc)},
            headers={"Retry-After": str(exc.retry_after)},
        )

    try:
        result = analyze_qr_content(payload.content)
    except InvalidQRContent as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    saved = save_scan(
        db,
        int(current_user.id),
        "qr",
        "QR content",
        result.get("risk_score"),
        result.get("risk_level"),
        result,
    )

    return {
        "success": True,
        "status": "completed",
        "type": "qr",
        "payload": {"content_length": len(payload.content)},
        "result": result,
        **scan_persistence_metadata(saved),
    }


@router.post("/port")
async def port_scan(
    payload: PortScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        enforce_port_scan_rate_limit(int(current_user.id))
    except PortScanRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={"success": False, "error": str(exc)},
            headers={
                "Cache-Control": "no-store",
                "Retry-After": str(exc.retry_after),
            },
        )

    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(
                scan_ports,
                payload.target,
                payload.ports,
                timeout=payload.timeout,
            ),
            timeout=PORT_SCAN_TOTAL_TIMEOUT_SECONDS,
        )
        open_count = len(result["open_ports"])
        unknown_count = len(result["unknown_ports"])
        risk_score = 100 if open_count else 0
        risk_level = "HIGH" if open_count else "LOW"
        saved = save_scan(
            db,
            int(current_user.id),
            "port",
            payload.target,
            risk_score,
            risk_level,
            {
                "open_ports": result["open_ports"],
                "closed_ports": result["closed_ports"],
                "blocked_ports": result["blocked_ports"],
                "unknown_ports": result["unknown_ports"],
                "unknown_count": unknown_count,
            },
        )
        return {
            "success": True,
            "target": result["target"],
            "requested_ports": result["requested_ports"],
            "open_ports": result["open_ports"],
            "closed_ports": result["closed_ports"],
            "blocked_ports": result["blocked_ports"],
            "unknown_ports": result["unknown_ports"],
            "results": result["results"],
            **scan_persistence_metadata(saved),
        }
    except InvalidPortScanTarget as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except UnauthorizedPortScanTarget as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except UnsafePortScanTarget as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (InvalidPortList, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except PortScanResolutionError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (asyncio.TimeoutError, PortScanDeadlineExceeded) as exc:
        raise HTTPException(
            status_code=504,
            detail="Port scan exceeded its total time limit.",
        ) from exc
    except PortScanConcurrencyLimitExceeded as exc:
        return JSONResponse(
            status_code=503,
            content={"success": False, "error": str(exc)},
            headers={"Cache-Control": "no-store", "Retry-After": "1"},
        )
