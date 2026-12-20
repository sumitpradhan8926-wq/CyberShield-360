from __future__ import annotations

from app.config import settings


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_security_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {name.lower() for name, _ in headers}
                path = scope.get("path", "")
                documentation_path = (
                    path.startswith(("/docs", "/redoc"))
                    or path == "/openapi.json"
                )
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (
                        b"permissions-policy",
                        b"camera=(), microphone=(), geolocation=()",
                    ),
                ]
                if not documentation_path:
                    defaults.append(
                        (
                            b"content-security-policy",
                            b"default-src 'none'; frame-ancestors 'none'; "
                            b"base-uri 'none'; form-action 'none'",
                        )
                    )
                if settings.env.strip().lower() in {"prod", "production"}:
                    defaults.append(
                        (
                            b"strict-transport-security",
                            b"max-age=31536000",
                        )
                    )
                for name, value in defaults:
                    if name not in existing:
                        headers.append((name, value))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_security_headers)
