# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for SARIF v2.1.0 SEC-06 ingestion and fleet.lock.json drift."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

import pytest

from qa_hub.domain.fleet_lock import (
    FleetLockValidationError,
    evaluate_fleet_lock,
    parse_fleet_hmac_sidecar,
    verify_fleet_lock_hmac,
)
from qa_hub.domain.sarif import SarifValidationError, parse_sarif_report


def _sample_sarif() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "qa-11x-stig-scanner"}},
                "results": [
                    {
                        "ruleId": "SEC-14",
                        "level": "error",
                        "properties": {"severity": "CRITICAL"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "backend/src/db.py"}
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEC-06",
                        "level": "error",
                        "properties": {"security-severity": "9.4"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "backend/src/log.py"}
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEC-08",
                        "level": "error",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "frontend/nginx/default.conf"
                                    }
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "QA-01",
                        "level": "warning",
                        "locations": [],
                    },
                    {
                        "ruleId": "INFO-01",
                        "level": "note",
                        "suppressions": [
                            {"kind": "inSource", "justification": "ADR-001"}
                        ],
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": ""}}}
                        ],
                    },
                ],
            }
        ],
    }


def test_parse_sarif_nominal_counts_and_suppressions() -> None:
    summary = parse_sarif_report(_sample_sarif(), max_bytes=100_000)
    assert summary.tool_name == "qa-11x-stig-scanner"
    assert summary.critical_count == 2
    assert summary.high_count == 1
    assert summary.medium_count == 1
    assert summary.low_count == 0
    assert summary.suppression_count == 1
    assert len(summary.rules_summary) == 5


def test_parse_sarif_rejects_embedded_code_secrets_size_and_paths() -> None:
    with pytest.raises(SarifValidationError, match="byte limit"):
        parse_sarif_report(_sample_sarif(), max_bytes=10)

    with pytest.raises(SarifValidationError, match=r"2\.1\.0"):
        parse_sarif_report({"version": "2.0.0", "runs": [{}]}, max_bytes=10_000)

    with pytest.raises(SarifValidationError, match="at least one run"):
        parse_sarif_report({"version": "2.1.0", "runs": []}, max_bytes=10_000)

    with pytest.raises(SarifValidationError, match="must be a list"):
        parse_sarif_report(
            {"version": "2.1.0", "runs": [{"results": "bad"}]}, max_bytes=10_000
        )

    embedded = _sample_sarif()
    embedded["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"] = {
        "snippet": {"text": "secret_code()"}
    }
    with pytest.raises(SarifValidationError, match="SEC-06"):
        parse_sarif_report(embedded, max_bytes=100_000)

    secret_leak = _sample_sarif()
    synthetic_key = "AKIA" + ("F" * 16)
    secret_leak["runs"][0]["results"][0]["message"] = {
        "text": f"Found {synthetic_key} in file"
    }
    with pytest.raises(SarifValidationError, match="secret pattern"):
        parse_sarif_report(secret_leak, max_bytes=100_000)

    abs_path = _sample_sarif()
    abs_path["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] = "/etc/passwd"
    with pytest.raises(SarifValidationError, match="relative path"):
        parse_sarif_report(abs_path, max_bytes=100_000)

    traversal = _sample_sarif()
    traversal["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] = "../../secrets.env"
    with pytest.raises(SarifValidationError, match="path traversal"):
        parse_sarif_report(traversal, max_bytes=100_000)


def _canonical_fleet_lock() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "manifest_sha256": "sha256:" + ("1" * 64),
        "certified_at": "2026-12-14T10:00:00Z",
        "images": [
            {
                "id": "python-uv-3.15",
                "group": "qa-11x",
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": "sha256:" + ("a" * 64),
                "platforms": ["linux/amd64", "linux/arm64"],
                "certified": True,
                "source_dir": "docker-qa/python-uv",
            },
            {
                "id": "keydb-sidecar",
                "group": "third-party",
                "repo": "eqalpha/keydb",
                "tag": "latest",
                "digest": "sha256:" + ("b" * 64),
                "platforms": ["linux/amd64"],
                "certified": False,
            },
        ],
    }


def test_evaluate_fleet_lock_nominal_drift_and_retires_legacy() -> None:
    canonical_lock = _canonical_fleet_lock()
    report = evaluate_fleet_lock(canonical_lock)
    assert report.images_count == 2
    assert report.drift_count == 1
    assert report.drifted_images == ["keydb-sidecar"]
    assert report.certified_at == "2026-12-14T10:00:00Z"
    assert len(report.fleet_lock_sha256) == 64

    baseline_report = evaluate_fleet_lock(
        canonical_lock, baseline_digests={"python-uv-3.15": "sha256:" + ("f" * 64)}
    )
    assert baseline_report.drift_count == 2
    assert set(baseline_report.drifted_images) == {"python-uv-3.15", "keydb-sidecar"}

    with pytest.raises(FleetLockValidationError, match=r"Invalid fleet\.lock\.json"):
        evaluate_fleet_lock({"schema_version": "1.0", "images": []})

    with pytest.raises(FleetLockValidationError):
        evaluate_fleet_lock({**canonical_lock, "unexpected": True})

    # Retired v0.1.0 legacy fleet lock shape must be rejected fail-closed
    legacy_lock = {
        "schema_version": "0.1.0",
        "fleet_version": "3.20.0",
        "images": [
            {
                "id": "python-uv-3.15",
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": "sha256:" + ("a" * 64),
                "status": "OK",
            }
        ],
    }
    with pytest.raises(FleetLockValidationError, match=r"Invalid fleet\.lock\.json"):
        evaluate_fleet_lock(legacy_lock)


def test_fleet_lock_hmac_sidecar_verification_and_fail_closed() -> None:
    canonical_lock = _canonical_fleet_lock()
    secret = b"fake-fleet-sync-hmac-secret-11x"
    rendered = (json.dumps(canonical_lock, indent=2) + "\n").encode("utf-8")
    digest_hex = hmac.new(secret, rendered, hashlib.sha256).hexdigest()
    sidecar_line = f"hmac-sha256:{digest_hex}  fleet.lock.json\n"

    # Unsigned allowed only when neither sidecar nor signing key is present
    assert verify_fleet_lock_hmac(canonical_lock, None, None) is False

    # Valid qa-11x-fleet-sync .hmac sidecar, prefixed tag, bare hex, and raw_payload_b64
    prefixed_tag = f"hmac-sha256:{digest_hex}"
    assert parse_fleet_hmac_sidecar(sidecar_line) == digest_hex
    assert verify_fleet_lock_hmac(canonical_lock, sidecar_line, secret) is True
    assert verify_fleet_lock_hmac(canonical_lock, prefixed_tag, secret) is True
    assert verify_fleet_lock_hmac(canonical_lock, digest_hex, secret) is True
    raw_b64 = base64.b64encode(rendered).decode("ascii")
    ok_raw = verify_fleet_lock_hmac(
        canonical_lock, sidecar_line, secret, raw_payload_b64=raw_b64
    )
    assert ok_raw is True

    # Fail-closed: missing sidecar when key configured; sidecar without key; mismatch
    with pytest.raises(FleetLockValidationError, match="missing required HMAC"):
        verify_fleet_lock_hmac(canonical_lock, None, secret)
    with pytest.raises(FleetLockValidationError, match="no configured HMAC key"):
        verify_fleet_lock_hmac(canonical_lock, sidecar_line, None)
    with pytest.raises(FleetLockValidationError, match="verification failed"):
        verify_fleet_lock_hmac(
            canonical_lock, f"hmac-sha256:{'0' * 64}  fleet.lock.json\n", secret
        )
    with pytest.raises(FleetLockValidationError, match="verification failed"):
        verify_fleet_lock_hmac(canonical_lock, sidecar_line, b"wrong-key")


def test_fleet_lock_hmac_sidecar_rejects_malformed_inputs() -> None:
    canonical_lock = _canonical_fleet_lock()
    secret = b"fake-fleet-sync-hmac-secret-11x"
    digest_hex = "a" * 64

    with pytest.raises(FleetLockValidationError, match="sidecar format"):
        parse_fleet_hmac_sidecar("   ")
    with pytest.raises(FleetLockValidationError, match="sidecar format"):
        parse_fleet_hmac_sidecar(f"hmac-sha256:{digest_hex} a b")
    with pytest.raises(FleetLockValidationError, match="Invalid filename"):
        parse_fleet_hmac_sidecar(f"hmac-sha256:{digest_hex}  ../evil.json")
    with pytest.raises(FleetLockValidationError, match="digest format"):
        parse_fleet_hmac_sidecar("sha256:not-valid-hex")
    with pytest.raises(FleetLockValidationError, match="raw payload base64"):
        verify_fleet_lock_hmac(
            canonical_lock,
            f"hmac-sha256:{digest_hex}",
            secret,
            raw_payload_b64="!!!bad-b64!!!",
        )
    other_b64 = base64.b64encode(b'{"other":1}').decode("ascii")
    with pytest.raises(FleetLockValidationError, match="does not match"):
        verify_fleet_lock_hmac(
            canonical_lock,
            f"hmac-sha256:{digest_hex}",
            secret,
            raw_payload_b64=other_b64,
        )


def test_req_003_sarif_r6_precedence_and_dedup() -> None:
    """Verify REQ-003 unified 4-level precedence, rejected suppressions, and dedup."""
    fp_a = "a" * 64
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qa-11x-r6",
                        "rules": [
                            {
                                "id": "RULE-HIGH",
                                "properties": {"security-severity": "7.5"},
                            },
                            {
                                "id": "RULE-MED",
                                "properties": {"security-severity": "5.0"},
                            },
                            {
                                "id": "RULE-LOW",
                                "properties": {"severity": "INFO"},
                            },
                            {
                                "id": "RULE-LVL",
                                "defaultConfiguration": {"level": "note"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "RULE-HIGH",
                        "properties": {"security-severity": "not-a-float"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": fp_a},
                        "suppressions": [
                            {"kind": "inSource", "status": "rejected"},
                        ],
                    },
                    {
                        "ruleId": "RULE-HIGH",
                        "properties": {"severity": "CRITICAL"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": fp_a},
                    },
                    {
                        "ruleId": "RULE-MED",
                        "properties": {"security-severity": "nan"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/b.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "RULE-LOW",
                        "properties": {"security-severity": True},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/c.py"},
                                    "region": {"startLine": 2},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "RULE-LVL",
                        "properties": {"security-severity": "1.5"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/d.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    summary = parse_sarif_report(sarif_doc, max_bytes=100_000)
    assert summary.critical_count == 1
    assert summary.medium_count == 1
    assert summary.low_count == 2
    assert summary.suppression_count == 0
    assert len(summary.findings) == 4
