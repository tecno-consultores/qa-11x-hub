# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""NFKC canonicalization, log token redaction (SEC-06), and CSV neutralization."""

from __future__ import annotations

import logging
import re
import unicodedata

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_TOKEN_REDACT_RE = re.compile(
    r"(?i)(bearer\s+|token['\"]?\s*[:=]\s*['\"]?)([A-Za-z0-9._~+/-]{8,})"
)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}/[a-z0-9][a-z0-9._-]{0,95}$")
_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def sanitize_text(value: str, max_len: int = 180) -> str:
    """Normalize UTF-8 via NFKC, strip ASCII control characters, and trim."""
    normalized = unicodedata.normalize("NFKC", value)
    cleaned = _CONTROL_CHAR_RE.sub(" ", normalized).strip()
    return cleaned[:max_len]


def validate_repo_slug(slug: str) -> str:
    """Validate normalized 'org/repo' slug format."""
    cleaned = sanitize_text(slug, max_len=180).lower()
    if not _SLUG_RE.match(cleaned):
        raise ValueError("Repository slug must match '<org>/<repo>' lowercase pattern")
    return cleaned


def is_raw_uuid(value: str) -> bool:
    """Return True if string is a bare UUID (forbidden in human audit actor fields)."""
    return bool(_UUID_V4_RE.match(value.strip()))


def neutralize_csv_cell(value: object) -> str:
    """Neutralize CSV formula injection (=, +, -, @, TAB, CR) per OWASP guidance."""
    text = sanitize_text(str(value), max_len=500)
    if text and text[0] in _CSV_DANGEROUS_PREFIXES:
        return f"'{text}"
    return text


def redact_secrets(message: str) -> str:
    """Redact Bearer and API tokens from diagnostic log messages (SEC-06)."""
    return _TOKEN_REDACT_RE.sub(r"\1[REDACTED]", message)


class TokenRedactingFilter(logging.Filter):
    """Logging filter that strips Bearer tokens before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize record message string in place."""
        record.msg = redact_secrets(str(record.msg))
        return True
