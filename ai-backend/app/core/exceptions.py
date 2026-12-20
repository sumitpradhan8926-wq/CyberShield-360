import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.security.scan_history_store import ScanHistoryPersistenceError

logger = logging.getLogger("cybershield")


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ScanHistoryPersistenceError)
    async def scan_history_persistence_exception_handler(
        request: Request,
        _exc: ScanHistoryPersistenceError,
    ):
        logger.error(
            "Completed scan could not be persisted on %s",
            request.url.path,
        )
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "scan_completed": True,
                "history_persisted": False,
                "alert_persisted": False,
                "error": "The scan completed, but its result could not be saved to history.",
                "code": "scan_history_persistence_failed",
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        logger.warning("HTTP error on %s: %s", request.url.path, exc.detail)
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "success": False,
                "error": exc.detail,
            },
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        safe_errors = [
            {
                "field": error.get("loc")[-1] if error.get("loc") else None,
                "location": error.get("loc"),
                "type": error.get("type"),
            }
            for error in exc.errors()
        ]
        logger.warning("Validation error on %s: %s", request.url.path, safe_errors)
        return JSONResponse(
            status_code=422,
            content={
                "success": False,
                "error": "Validation failed",
                "details": safe_errors,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled exception on %s", request.url.path)
        return JSONResponse(
            status_code=500,
            content={
                "success": False,
                "error": "Internal server error",
            },
        )
