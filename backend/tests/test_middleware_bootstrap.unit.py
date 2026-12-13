# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for OSHP middleware, validation error sanitization, and bootstrapper."""

from __future__ import annotations

import os
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.exceptions import RequestValidationError

from qa_hub.bootstrap import _ensure_tenant, _ensure_token, _TokenSpec, run_bootstrap
from qa_hub.security.middleware import OSHP_HEADERS, build_validation_error_response
from qa_hub.security.rbac import Role


def test_validation_error_response_prod_and_dev() -> None:
    exc = RequestValidationError([{"loc": ("body", "slug"), "msg": "required"}])
    prod_resp = build_validation_error_response(exc, is_production=True)
    assert prod_resp.status_code == 422
    assert prod_resp.headers["X-Frame-Options"] == OSHP_HEADERS["X-Frame-Options"]

    dev_resp = build_validation_error_response(exc, is_production=False)
    assert dev_resp.status_code == 422


async def test_bootstrap_idempotent_tenant_and_token_helpers() -> None:
    sess = MagicMock()
    sess.sync_session = MagicMock()
    sess.sync_session.info = {}
    existing_tid = uuid.uuid4()
    found = MagicMock()
    found.scalar_one_or_none.return_value = existing_tid
    sess.execute = AsyncMock(return_value=found)

    tid = await _ensure_tenant(sess, "demo", "Demo Org")
    assert tid == existing_tid

    await _ensure_token(sess, _TokenSpec(existing_tid, "", Role.OWNER, "demo-owner"))
    await _ensure_token(
        sess,
        _TokenSpec(existing_tid, "fake-demo-token-123456", Role.OWNER, "demo-owner"),
    )

    with patch.dict(os.environ, {"HUB_BOOTSTRAP_TENANT_SLUG": ""}, clear=False):
        await run_bootstrap()
