# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Shared SEC-06 anti-source-code / secret scanner and SEC-PATH-01 relative URI validator."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from qa_hub.security.sanitize import sanitize_text

FORBIDDEN_CODE_KEYS: frozenset[str] = frozenset(
    {"snippet", "contextRegion", "contents", "rendered"}
)
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}\b"),
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def contains_secret(text: str) -> bool:
    """Return True when text matches a known credential or private-key pattern."""
    return any(pattern.search(text) for pattern in _SECRET_PATTERNS)


def _scan_dict(
    mapping: dict[str, Any],
    error_factory: Callable[[str], Exception],
    context_label: str,
) -> None:
    for key, value in mapping.items():
        if key in FORBIDDEN_CODE_KEYS:
            raise error_factory(
                f"SEC-06 violation: embedded source field '{key}' is forbidden"
            )
        scan_forbidden_node(value, error_factory, context_label)


def _scan_list(
    items: list[Any],
    error_factory: Callable[[str], Exception],
    context_label: str,
) -> None:
    for item in items:
        scan_forbidden_node(item, error_factory, context_label)


def scan_forbidden_node(
    node: Any,
    error_factory: Callable[[str], Exception],
    context_label: str = "payload",
) -> None:
    """Recursively reject embedded source fields and unredacted secret patterns."""
    if isinstance(node, dict):
        _scan_dict(node, error_factory, context_label)
        return
    if isinstance(node, list):
        _scan_list(node, error_factory, context_label)
        return
    if isinstance(node, str) and contains_secret(node):
        raise error_factory(
            f"SEC-06 violation: secret pattern detected in {context_label}"
        )


def _assert_relative_parts(
    cleaned: str,
    error_factory: Callable[[str], Exception],
    label: str,
) -> str:
    if cleaned.startswith("/") or _WINDOWS_DRIVE_RE.match(cleaned):
        raise error_factory(f"{label} URI must be a relative path")
    raw_parts = cleaned.split("/")
    if ".." in raw_parts:
        raise error_factory(f"{label} URI cannot contain path traversal")
    return "/".join(filter(None, raw_parts))


def sanitize_relative_uri(
    raw_uri: str,
    error_factory: Callable[[str], Exception],
    label: str = "SARIF artifact",
    default: str = "unknown",
) -> str:
    """Normalize and confine a relative artifact path under SEC-PATH-01."""
    cleaned = sanitize_text(raw_uri, max_len=240).replace("\\", "/")
    if not cleaned:
        return default
    return _assert_relative_parts(cleaned, error_factory, label)
