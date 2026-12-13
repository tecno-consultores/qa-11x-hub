# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Zero-source-code SARIF v2.1.0 ingestion parser with SEC-06 anti-leakage checks."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from qa_hub.security.sanitize import sanitize_text

_FORBIDDEN_CODE_KEYS = frozenset({"snippet", "contextRegion", "contents", "rendered"})
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}\b"),
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_LEVEL_MAP = {"error": "high", "warning": "medium", "note": "low", "none": "low"}


class SarifValidationError(ValueError):
    """Raised when a SARIF payload violates schema, size, or SEC-06 zero-source rules."""


@dataclass(frozen=True, slots=True)
class SarifSummary:
    """Aggregated SARIF posture summary containing zero source code."""

    tool_name: str
    sarif_version: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    suppression_count: int
    rules_summary: list[dict[str, Any]]


def _contains_secret(text: str) -> bool:
    return any(pattern.search(text) for pattern in _SECRET_PATTERNS)


def _scan_dict(mapping: dict[str, Any]) -> None:
    for key, value in mapping.items():
        if key in _FORBIDDEN_CODE_KEYS:
            raise SarifValidationError(
                f"SEC-06 violation: embedded source field '{key}' is forbidden"
            )
        _scan_forbidden_node(value)


def _scan_list(items: list[Any]) -> None:
    for item in items:
        _scan_forbidden_node(item)


def _scan_forbidden_node(node: Any) -> None:
    if isinstance(node, dict):
        _scan_dict(node)
        return
    if isinstance(node, list):
        _scan_list(node)
        return
    if isinstance(node, str) and _contains_secret(node):
        raise SarifValidationError("SEC-06 violation: secret pattern detected in SARIF")


def _assert_relative_parts(cleaned: str) -> str:
    if cleaned.startswith("/") or _WINDOWS_DRIVE_RE.match(cleaned):
        raise SarifValidationError("SARIF artifact URI must be a relative path")
    raw_parts = cleaned.split("/")
    if ".." in raw_parts:
        raise SarifValidationError("SARIF artifact URI cannot contain path traversal")
    return "/".join(filter(None, raw_parts))


def _sanitize_relative_uri(raw_uri: str) -> str:
    cleaned = sanitize_text(raw_uri, max_len=240).replace("\\", "/")
    if not cleaned:
        return "unknown"
    return _assert_relative_parts(cleaned)


def _is_critical_properties(props: Any) -> bool:
    if not isinstance(props, dict):
        return False
    if str(props.get("severity", "")).upper() == "CRITICAL":
        return True
    raw_score = props.get("security-severity")
    return raw_score is not None and float(str(raw_score)) >= 9.0


def _classify_severity(result: dict[str, Any]) -> str:
    if _is_critical_properties(result.get("properties")):
        return "critical"
    level = str(result.get("level", "warning")).lower()
    return _LEVEL_MAP.get(level, "medium")


def _nested_dict(obj: Any, key: str) -> dict[str, Any]:
    if isinstance(obj, dict) and isinstance(obj.get(key), dict):
        return dict(obj[key])
    return {}


def _extract_sample_uri(result: dict[str, Any]) -> str:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return "unknown"
    phys = _nested_dict(locations[0], "physicalLocation")
    art = _nested_dict(phys, "artifactLocation")
    return _sanitize_relative_uri(str(art.get("uri", "unknown")))


def _extract_tool_name(run: dict[str, Any]) -> str:
    driver = _nested_dict(_nested_dict(run, "tool"), "driver")
    return sanitize_text(str(driver.get("name", "unknown")), max_len=120)


def _aggregate_result(
    result: dict[str, Any],
    counts: dict[str, int],
    rule_buckets: dict[tuple[str, str], dict[str, Any]],
) -> None:
    severity = _classify_severity(result)
    rule_id = sanitize_text(str(result.get("ruleId", "UNKNOWN-RULE")), max_len=120)
    sample_uri = _extract_sample_uri(result)
    suppressions = result.get("suppressions")
    suppressed_count = len(suppressions) if isinstance(suppressions, list) else 0
    is_suppressed = suppressed_count > 0
    counts["suppression" if is_suppressed else severity] += (
        suppressed_count if is_suppressed else 1
    )
    bucket_key = (rule_id, severity)
    bucket = rule_buckets.setdefault(
        bucket_key,
        {
            "rule_id": rule_id,
            "severity": severity,
            "count": 0,
            "suppressed": 0,
            "sample_uri": sample_uri,
        },
    )
    bucket["suppressed" if is_suppressed else "count"] += 1


def _check_sarif_size(sarif_doc: dict[str, Any], max_bytes: int) -> None:
    encoded = json.dumps(sarif_doc, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_bytes:
        raise SarifValidationError(f"SARIF payload exceeds {max_bytes} byte limit")


def _filter_dict_runs(runs: list[Any]) -> list[dict[str, Any]]:
    return [run for run in runs if isinstance(run, dict)]


def _validate_sarif_runs(
    sarif_doc: dict[str, Any], max_bytes: int
) -> list[dict[str, Any]]:
    _check_sarif_size(sarif_doc, max_bytes)
    if sarif_doc.get("version") != "2.1.0":
        raise SarifValidationError("Only SARIF version '2.1.0' is supported")
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise SarifValidationError("SARIF document must contain at least one run")
    return _filter_dict_runs(runs)


def _process_run(
    run: dict[str, Any],
    counts: dict[str, int],
    rule_buckets: dict[tuple[str, str], dict[str, Any]],
) -> None:
    results = run.get("results", [])
    if not isinstance(results, list):
        raise SarifValidationError("SARIF run.results must be a list")
    for result in results:
        if isinstance(result, dict):
            _aggregate_result(result, counts, rule_buckets)


def parse_sarif_report(sarif_doc: dict[str, Any], max_bytes: int) -> SarifSummary:
    """Validate SARIF v2.1.0, block source/secret leaks, and aggregate counts."""
    runs = _validate_sarif_runs(sarif_doc, max_bytes)
    _scan_forbidden_node(runs)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "suppression": 0}
    rule_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    for run in runs:
        _process_run(run, counts, rule_buckets)
    tool_name = _extract_tool_name(runs[0]) if runs else "unknown"
    return SarifSummary(
        tool_name=tool_name,
        sarif_version="2.1.0",
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        suppression_count=counts["suppression"],
        rules_summary=sorted(
            rule_buckets.values(), key=lambda item: (item["severity"], item["rule_id"])
        ),
    )
