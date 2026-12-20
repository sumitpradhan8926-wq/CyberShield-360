from __future__ import annotations

import tempfile
from pathlib import Path

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse


def temp_root_is_outside_frontend(temp_root: Path | None = None) -> bool:
    resolved_temp_root = (temp_root or Path(tempfile.gettempdir())).resolve()
    frontend_root = Path(__file__).resolve().parents[3] / "frontend"
    try:
        resolved_temp_root.relative_to(frontend_root.resolve())
    except ValueError:
        return True
    return False


class UploadRequestSizeLimitMiddleware:
    def __init__(self, app, path: str, max_request_bytes: int):
        self.app = app
        self.path = path.rstrip("/")
        self.max_request_bytes = max_request_bytes

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope.get("path", "").rstrip("/") != self.path
        ):
            await self.app(scope, receive, send)
            return

        if not temp_root_is_outside_frontend():
            await JSONResponse(
                status_code=503,
                content={
                    "success": False,
                    "error": "Server temporary directory must be outside the frontend tree.",
                },
            )(scope, receive, send)
            return

        content_length = next(
            (
                value.decode("latin-1")
                for name, value in scope.get("headers", [])
                if name.lower() == b"content-length"
            ),
            None,
        )
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError:
                await JSONResponse(
                    status_code=400,
                    content={"success": False, "error": "Invalid Content-Length header."},
                )(scope, receive, send)
                return
            if declared_length < 0:
                await JSONResponse(
                    status_code=400,
                    content={"success": False, "error": "Invalid Content-Length header."},
                )(scope, receive, send)
                return
            if declared_length > self.max_request_bytes:
                await JSONResponse(
                    status_code=413,
                    content={
                        "success": False,
                        "error": "Upload request exceeds the configured size limit.",
                    },
                )(scope, receive, send)
                return

        bytes_received = 0

        async def limited_receive():
            nonlocal bytes_received
            message = await receive()
            if message["type"] == "http.request":
                bytes_received += len(message.get("body", b""))
                if bytes_received > self.max_request_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail="Upload request exceeds the configured size limit.",
                    )
            return message

        await self.app(scope, limited_receive, send)
