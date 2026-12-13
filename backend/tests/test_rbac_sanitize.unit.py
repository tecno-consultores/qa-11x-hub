# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for RBAC service guard, NFKC sanitization, CSV neutralization, and redaction."""

from __future__ import annotations

import logging

import pytest

from qa_hub.security.rbac import (
    ADMIN_ROLES,
    INGEST_ROLES,
    READ_ROLES,
    AuthContext,
    AuthorizationError,
    assert_service_role,
    hash_api_token,
    token_prefix,
)
from qa_hub.security.sanitize import (
    TokenRedactingFilter,
    is_raw_uuid,
    neutralize_csv_cell,
    redact_secrets,
    sanitize_text,
    validate_repo_slug,
)


def test_service_layer_rbac_enforcement(
    owner_auth: AuthContext,
    auditor_auth: AuthContext,
    ingestor_auth: AuthContext,
) -> None:
    assert_service_role(owner_auth, ADMIN_ROLES)
    assert_service_role(auditor_auth, READ_ROLES)
    assert_service_role(ingestor_auth, INGEST_ROLES)

    with pytest.raises(AuthorizationError):
        assert_service_role(auditor_auth, ADMIN_ROLES)
    with pytest.raises(AuthorizationError):
        assert_service_role(auditor_auth, INGEST_ROLES)
    with pytest.raises(AuthorizationError):
        assert_service_role(ingestor_auth, READ_ROLES)

    assert len(hash_api_token("fake-token-12345678")) == 64
    assert token_prefix("fake-token-12345678") == "fake-tok"
    assert token_prefix("abc123") == "abc1"


def test_sanitization_csv_neutralization_and_log_redaction() -> None:
    assert sanitize_text("  hello\r\nworld\x00 ") == "hello  world"
    assert (
        validate_repo_slug("Tecno-Consultores/QA-11X-Hub")
        == "tecno-consultores/qa-11x-hub"
    )

    with pytest.raises(ValueError, match="org>/<repo"):
        validate_repo_slug("../invalid-slug")

    assert is_raw_uuid("12345678-1234-4123-8123-1234567890ab") is True
    assert is_raw_uuid("alpha-owner") is False

    assert neutralize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert neutralize_csv_cell("+1+1") == "'+1+1"
    assert neutralize_csv_cell("-2+3") == "'-2+3"
    assert neutralize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert neutralize_csv_cell("safe-repo") == "safe-repo"

    redacted = redact_secrets("Authorization: Bearer fake-secret-token-value-999")
    assert "fake-secret-token-value-999" not in redacted
    assert "[REDACTED]" in redacted

    filt = TokenRedactingFilter()
    rec = logging.LogRecord(
        name="qa_hub",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Header Bearer fake-very-secret-token-1234",
        args=(),
        exc_info=None,
    )
    assert filt.filter(rec) is True
    assert "fake-very-secret-token-1234" not in str(rec.msg)
