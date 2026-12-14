# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Strict JSON parser and ASGI middleware rejecting duplicate object keys fail-closed."""

from __future__ import annotations

import json
from typing import Any

from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from qa_hub.security.middleware import OSHP_HEADERS

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH"})


class DuplicateJsonKeyError(ValueError):
    """Raised when a JSON payload contains duplicate keys in any object."""


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise DuplicateJsonKeyError(f"Duplicate JSON key detected: '{key}'")
        result[key] = val
    return result


def loads_strict_json(raw: bytes | str) -> Any:
    """Parse JSON while failing closed on duplicate object keys."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    return json.loads(text, object_pairs_hook=_reject_duplicate_pairs)


def _is_json_mutation(scope: Scope) -> bool:
    if scope.get("type") != "http":
        return False
    if str(scope.get("method", "")).upper() not in _MUTATING_METHODS:
        return False
    headers = dict(scope.get("headers") or ())
    content_type = headers.get(b"content-type", b"").decode("latin-1").lower()
    return "application/json" in content_type


async def _read_full_body(receive: Receive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        chunks.append(bytes(message.get("body", b"")))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


def _validate_body_for_duplicates(body: bytes) -> str | None:
    if not body.strip():
        return None
    try:
        loads_strict_json(body)
    except DuplicateJsonKeyError as exc:
        return str(exc)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return None


def _make_replay_receive(body: bytes) -> Receive:
    sent = False

    async def _replay_receive() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    return _replay_receive


class StrictJsonBodyMiddleware:
    """ASGI middleware rejecting duplicate JSON keys on mutating requests (HTTP 422)."""

    def __init__(self, app: ASGIApp, *, is_production: bool = False) -> None:
        self._app = app
        self._is_production = is_production

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Inspect JSON mutation bodies for duplicate keys before routing."""
        if not _is_json_mutation(scope):
            await self._app(scope, receive, send)
            return

        body = await _read_full_body(receive)
        dup_error = _validate_body_for_duplicates(body)
        if dup_error is not None:
            detail = "Invalid request payload" if self._is_production else dup_error
            resp = JSONResponse(
                status_code=422, content={"detail": detail}, headers=OSHP_HEADERS
            )
            await resp(scope, receive, send)
            return

        await self._app(scope, _make_replay_receive(body), send)
