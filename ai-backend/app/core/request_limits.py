from __future__ import annotations

from starlette.responses import JSONResponse


class RequestBodySizeLimitMiddleware:
    def __init__(
        self,
        app,
        path: str,
        max_request_bytes: int,
        error_message: str = "Email header request exceeds the maximum request size.",
    ):
        self.app = app
        self.path = path.rstrip("/")
        self.max_request_bytes = max_request_bytes
        self.error_message = error_message

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path", "").rstrip("/") != self.path:
            await self.app(scope, receive, send)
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
                response = JSONResponse(
                    status_code=400,
                    content={"success": False, "error": "Invalid Content-Length header."},
                )
                await response(scope, receive, send)
                return
            if declared_length < 0:
                response = JSONResponse(
                    status_code=400,
                    content={"success": False, "error": "Invalid Content-Length header."},
                )
                await response(scope, receive, send)
                return
            if declared_length > self.max_request_bytes:
                response = JSONResponse(
                    status_code=413,
                    content={
                        "success": False,
                        "error": self.error_message,
                    },
                )
                await response(scope, receive, send)
                return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.max_request_bytes:
                response = JSONResponse(
                    status_code=413,
                    content={
                        "success": False,
                        "error": self.error_message,
                    },
                )
                await response(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        request_body = bytes(body)
        body_sent = False

        async def replay_receive():
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": request_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)
