# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Zero-source-code SARIF v2.1.0 ingestion parser aligned to unified R6 profile."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from qa_hub.domain._sec06 import sanitize_relative_uri, scan_forbidden_node
from qa_hub.security.sanitize import sanitize_text

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_LEVEL_MAP = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
_SEVERITY_ALIASES = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "low",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_CVSS_THRESHOLDS: tuple[tuple[float, str], ...] = (
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
)


class SarifValidationError(ValueError):
    """Raised when a SARIF payload violates schema, size, or SEC-06 zero-source rules."""


@dataclass(frozen=True, slots=True)
class SarifFindingMeta:
    """Zero-source deduplicated finding metadata tracked across scans."""

    fingerprint: str
    rule_id: str
    severity: str
    artifact_uri: str
    start_line: int
    is_suppressed: bool
    suppression_justification: str | None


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
    findings: tuple[SarifFindingMeta, ...] = ()


def _nested_dict(obj: Any, key: str) -> dict[str, Any]:
    if isinstance(obj, dict) and isinstance(obj.get(key), dict):
        return dict(obj[key])
    return {}


def _parse_severity_label(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    return _SEVERITY_ALIASES.get(raw.strip().upper())


def _parse_finite_float(raw: Any) -> float | None:
    if isinstance(raw, bool):
        return None
    try:
        score = float(str(raw).strip())
    except (ValueError, TypeError):
        return None
    return score if math.isfinite(score) else None


def _score_to_severity(score: float) -> str:
    for threshold, label in _CVSS_THRESHOLDS:
        if score >= threshold:
            return label
    return "low"


def _parse_security_score(raw: Any) -> str | None:
    score = _parse_finite_float(raw)
    return _score_to_severity(score) if score is not None else None


def _severity_from_props(props: Any) -> str | None:
    if not isinstance(props, dict):
        return None
    return _parse_severity_label(props.get("severity")) or _parse_security_score(
        props.get("security-severity")
    )


def _severity_from_level(result: dict[str, Any], rule: dict[str, Any]) -> str:
    raw_level = result.get("level")
    if isinstance(raw_level, str) and raw_level.lower() in _LEVEL_MAP:
        return _LEVEL_MAP[raw_level.lower()]
    default_cfg = _nested_dict(rule, "defaultConfiguration")
    rule_level = str(default_cfg.get("level", "")).lower()
    return _LEVEL_MAP.get(rule_level, "medium")


def _classify_severity(result: dict[str, Any], rule: dict[str, Any]) -> str:
    """Classify finding using exact R6 4-level precedence (CRITICAL|HIGH|MEDIUM|LOW)."""
    return (
        _severity_from_props(result.get("properties"))
        or _severity_from_props(rule.get("properties"))
        or _severity_from_level(result, rule)
    )


def _extract_start_line(phys: dict[str, Any]) -> int:
    raw_line = _nested_dict(phys, "region").get("startLine", 0)
    if isinstance(raw_line, int) and not isinstance(raw_line, bool):
        return max(0, raw_line)
    return 0


def _extract_location(result: dict[str, Any]) -> tuple[str, int]:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return "unknown", 0
    phys = _nested_dict(locations[0], "physicalLocation")
    art = _nested_dict(phys, "artifactLocation")
    uri = sanitize_relative_uri(
        str(art.get("uri", "unknown")), SarifValidationError, "SARIF artifact"
    )
    return uri, _extract_start_line(phys)


def _extract_fingerprint(
    result: dict[str, Any], rule_id: str, uri: str, start_line: int
) -> str:
    partial = _nested_dict(result, "partialFingerprints")
    candidate = partial.get("primaryLocationLineHash")
    if isinstance(candidate, str) and _HEX64_RE.match(candidate):
        return candidate
    raw_key = f"{rule_id}|{uri}|{start_line}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _is_active_suppression(sup: Any) -> bool:
    return isinstance(sup, dict) and str(sup.get("status", "")).lower() != "rejected"


def _active_suppressions(suppressions: list[Any]) -> list[dict[str, Any]]:
    return [sup for sup in suppressions if _is_active_suppression(sup)]


def _extract_justification(entry: dict[str, Any]) -> str | None:
    text = sanitize_text(str(entry.get("justification", "")), max_len=200)
    return text or None


def _extract_effective_suppression(result: dict[str, Any]) -> tuple[bool, str | None]:
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list):
        return False, None
    active = _active_suppressions(suppressions)
    if not active:
        return False, None
    return True, _extract_justification(active[0])


def _is_named_rule(rule: Any) -> bool:
    return isinstance(rule, dict) and isinstance(rule.get("id"), str)


def _extract_rules_map(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = _nested_dict(_nested_dict(run, "tool"), "driver")
    rules = driver.get("rules")
    if not isinstance(rules, list):
        return {}
    return {str(rule["id"]): rule for rule in rules if _is_named_rule(rule)}


def _extract_tool_name(run: dict[str, Any]) -> str:
    driver = _nested_dict(_nested_dict(run, "tool"), "driver")
    return sanitize_text(str(driver.get("name", "unknown")), max_len=120)


def _should_replace_finding(
    existing: SarifFindingMeta, incoming: SarifFindingMeta
) -> bool:
    higher_sev = _SEVERITY_RANK[incoming.severity] > _SEVERITY_RANK[existing.severity]
    becomes_active = existing.is_suppressed and not incoming.is_suppressed
    return higher_sev or becomes_active


def _merge_finding(
    existing: SarifFindingMeta | None, incoming: SarifFindingMeta
) -> SarifFindingMeta:
    if existing is None or _should_replace_finding(existing, incoming):
        return incoming
    return existing


def _extract_finding_meta(
    result: dict[str, Any], rules_map: dict[str, dict[str, Any]]
) -> SarifFindingMeta:
    rule_id = sanitize_text(str(result.get("ruleId", "UNKNOWN-RULE")), max_len=120)
    rule = rules_map.get(rule_id, {})
    severity = _classify_severity(result, rule)
    uri, start_line = _extract_location(result)
    fingerprint = _extract_fingerprint(result, rule_id, uri, start_line)
    is_suppressed, justification = _extract_effective_suppression(result)
    return SarifFindingMeta(
        fingerprint=fingerprint,
        rule_id=rule_id,
        severity=severity,
        artifact_uri=uri,
        start_line=start_line,
        is_suppressed=is_suppressed,
        suppression_justification=justification,
    )


def _collect_run_findings(
    run: dict[str, Any], deduped: dict[str, SarifFindingMeta]
) -> None:
    results = run.get("results", [])
    if not isinstance(results, list):
        raise SarifValidationError("SARIF run.results must be a list")
    rules_map = _extract_rules_map(run)
    for result in results:
        if isinstance(result, dict):
            meta = _extract_finding_meta(result, rules_map)
            deduped[meta.fingerprint] = _merge_finding(
                deduped.get(meta.fingerprint), meta
            )


def _summarize_findings(
    findings: tuple[SarifFindingMeta, ...],
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "suppression": 0}
    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    for item in findings:
        counts["suppression" if item.is_suppressed else item.severity] += 1
        bucket = buckets.setdefault(
            (item.rule_id, item.severity),
            {
                "rule_id": item.rule_id,
                "severity": item.severity,
                "count": 0,
                "suppressed": 0,
                "sample_uri": item.artifact_uri,
            },
        )
        bucket["suppressed" if item.is_suppressed else "count"] += 1
    ordered = sorted(
        buckets.values(), key=lambda entry: (entry["severity"], entry["rule_id"])
    )
    return counts, ordered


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


def parse_sarif_report(sarif_doc: dict[str, Any], max_bytes: int) -> SarifSummary:
    """Validate SARIF v2.1.0 (R6), block SEC-06 leaks, deduplicate, and aggregate."""
    runs = _validate_sarif_runs(sarif_doc, max_bytes)
    scan_forbidden_node(runs, SarifValidationError, "SARIF")
    deduped: dict[str, SarifFindingMeta] = {}
    for run in runs:
        _collect_run_findings(run, deduped)
    findings = tuple(sorted(deduped.values(), key=lambda item: item.fingerprint))
    counts, rules_summary = _summarize_findings(findings)
    tool_name = _extract_tool_name(runs[0]) if runs else "unknown"
    return SarifSummary(
        tool_name=tool_name,
        sarif_version="2.1.0",
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        suppression_count=counts["suppression"],
        rules_summary=rules_summary,
        findings=findings,
    )
