# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""OWASP OSHP response headers middleware and production 422 sanitization."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

OSHP_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
    ),
    "X-Permitted-Cross-Domain-Policies": "none",
}


class OshpHeadersMiddleware(BaseHTTPMiddleware):
    """Inject strict OWASP Security Headers on every API response."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Apply OSHP headers and strip server fingerprint header."""
        response = await call_next(request)
        for header_name, header_val in OSHP_HEADERS.items():
            response.headers[header_name] = header_val
        if "server" in response.headers:
            del response.headers["server"]
        return response


def build_validation_error_response(
    exc: RequestValidationError,
    is_production: bool,
) -> JSONResponse:
    """Return opaque 422 payload in production (APSC-DV-002430), detailed in dev/QA."""
    if is_production:
        return JSONResponse(
            status_code=422,
            content={"detail": "Invalid request payload"},
            headers=OSHP_HEADERS,
        )
    return JSONResponse(
        status_code=422,
        content={"detail": exc.errors()},
        headers=OSHP_HEADERS,
    )
