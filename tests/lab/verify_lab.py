# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Embedded offline laboratory harness for qa-11x-hub (<60s, --network none, Zero-Footprint).

Covers REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, REQ-006, REQ-007, REQ-008, and REQ-009.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

import hub_ingest_client
from qa_hub import __version__ as HUB_VERSION
from qa_hub.config import Settings, validate_production_secrets
from qa_hub.domain.attestation import SignatureStatus, verify_attestation
from qa_hub.domain.cosign import (
    CosignKeyValidationError,
    CosignStatus,
    CosignVerificationError,
    validate_cosign_public_key_pem,
    verify_cosign_bundle_offline,
)
from qa_hub.domain.fleet_lock import (
    FleetLockValidationError,
    evaluate_fleet_lock,
    verify_fleet_lock_hmac,
)
from qa_hub.domain.governance import (
    GovernancePayloadError,
    parse_ci_gate_result,
    parse_repo_metadata,
    verify_compliance_manifest,
)
from qa_hub.domain.sarif import SarifValidationError, parse_sarif_report
from qa_hub.schemas.repository import RepositoryCreate
from qa_hub.security.json_strict import DuplicateJsonKeyError, loads_strict_json

LAB_ROOT = Path(__file__).resolve().parent
REPO_ROOT = LAB_ROOT.parent.parent


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for file_path in sorted(root.rglob("*")):
        if file_path.is_file():
            rel = file_path.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(file_path.read_bytes()).hexdigest()
    return digests


def _load_json(path: Path) -> dict[str, Any]:
    parsed = loads_strict_json(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError(f"Expected JSON object in {path}")
    return parsed


def _assert_raises(exc_type: type[Exception], fn: Any, label: str) -> None:
    try:
        fn()
    except exc_type:
        return
    raise AssertionError(f"Expected {exc_type.__name__} for {label}")


def _verify_virgin(work_lab: Path) -> None:
    virgin = _load_json(work_lab / "fixtures" / "virgin" / "empty-tenant.json")
    assert virgin["repositories"] == []
    assert virgin["expected_merge_ready_pct"] == 0.0


def _verify_nominal(work_lab: Path) -> None:
    nom = work_lab / "fixtures" / "nominal"

    # REQ-001 / R1: manifest_sha256: null accepted with canonical SHA-256 verification
    att_res = verify_attestation(_load_json(nom / "pr_verdict_attestation.json"))
    assert att_res.status == SignatureStatus.VERIFIED_SHA256_ONLY
    assert att_res.parsed is not None and att_res.parsed.manifest_sha256 is None

    # REQ-002 / R2: canonical qa-11x-fleet-sync 1.0 lockfile + .hmac sidecar verification
    fleet_doc = _load_json(nom / "fleet.lock.json")
    fleet_res = evaluate_fleet_lock(fleet_doc)
    assert fleet_res.drift_count == 0
    assert fleet_res.certified_at == "2026-12-14T10:00:00Z"

    import hmac as _hmac

    _fleet_key = b"fake-lab-fleet-hmac-key-11x"
    _fleet_bytes = (nom / "fleet.lock.json").read_bytes()
    _fleet_hex = _hmac.new(_fleet_key, _fleet_bytes, hashlib.sha256).hexdigest()
    assert (
        verify_fleet_lock_hmac(
            fleet_doc, f"hmac-sha256:{_fleet_hex}  fleet.lock.json\n", _fleet_key
        )
        is True
    )
    _assert_raises(
        FleetLockValidationError,
        lambda: verify_fleet_lock_hmac(
            fleet_doc, f"hmac-sha256:{'0' * 64}  fleet.lock.json\n", _fleet_key
        ),
        "fleet lock tampered HMAC mutant",
    )

    # REQ-003 / R6: SARIF 2.1.0 4-level precedence + partialFingerprints + accepted suppression
    sarif_res = parse_sarif_report(_load_json(nom / "qa-11x-audit.sarif"), 2_097_152)
    assert sarif_res.high_count == 1
    assert sarif_res.suppression_count == 1
    assert len(sarif_res.findings) == 2

    # REQ-004: .qa-11x.json v3 metadata, bundle-manifest.json v1, ci_gate_result.json 1.0.0
    meta = parse_repo_metadata(_load_json(nom / "qa-11x-config.json"), "3.23.1")
    assert meta.declared_tier == "enterprise"
    assert meta.qa11x_version == "3.23.1"
    assert "fastapi" in meta.stacks

    manifest = verify_compliance_manifest(_load_json(nom / "bundle-manifest.json"))
    assert manifest.signature_status == SignatureStatus.VERIFIED_SHA256_ONLY
    assert manifest.parsed.verdict == "APTO PARA MERGE"

    ci_gate = parse_ci_gate_result(_load_json(nom / "ci_gate_result.json"))
    assert ci_gate.verdict == "PASS"
    assert ci_gate.provider == "gitlab"

    # v1.2.0 REQ-001 & REQ-003: Consumer-First mutation fields + pure-Python Cosign offline roundtrip
    ci_mut = parse_ci_gate_result(
        {
            **_load_json(nom / "ci_gate_result.json"),
            "mutation_msi_pct": 88.4,
            "mutation_mode": "incremental",
        }
    )
    assert ci_mut.mutation_msi_pct == 88.4
    assert ci_mut.mutation_mode == "incremental"

    import base64 as _b64
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric import ec as _ec

    _priv = _ec.generate_private_key(_ec.SECP256R1())
    _pub_pem = _priv.public_key().public_bytes(
        _ser.Encoding.PEM, _ser.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    _priv_pem = _priv.private_bytes(
        _ser.Encoding.PEM, _ser.PrivateFormat.PKCS8, _ser.NoEncryption()
    ).decode("utf-8")
    assert "BEGIN PUBLIC KEY" in validate_cosign_public_key_pem(_pub_pem)
    _assert_raises(
        CosignKeyValidationError,
        lambda: validate_cosign_public_key_pem(_priv_pem),
        "Cosign SEC-06 private key rejection",
    )
    _att_doc = _load_json(nom / "pr_verdict_attestation.json")
    _att_bytes = json.dumps(
        _att_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    _bundle = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": _b64.b64encode(hashlib.sha256(_att_bytes).digest()).decode("ascii"),
            },
            "signature": _b64.b64encode(
                _priv.sign(_att_bytes, _ec.ECDSA(_hashes.SHA256()))
            ).decode("ascii"),
        },
    }
    _cosign_ok = verify_cosign_bundle_offline(_att_doc, _bundle, _pub_pem)
    assert _cosign_ok.status == CosignStatus.VERIFIED_COSIGN
    _assert_raises(
        CosignVerificationError,
        lambda: verify_cosign_bundle_offline(_att_doc, None, _pub_pem),
        "Cosign signature stripping mutant",
    )
    _assert_raises(
        CosignVerificationError,
        lambda: verify_cosign_bundle_offline(
            {**_att_doc, "verdict": "BLOQUEADO"}, _bundle, _pub_pem
        ),
        "Cosign tamper mutant",
    )


def _verify_degraded_and_mutants(work_lab: Path) -> None:
    deg = work_lab / "fixtures" / "degraded"
    mut = work_lab / "mutants"

    # REQ-001: tampered attestation rejected
    bad_att = verify_attestation(_load_json(deg / "tampered_attestation.json"))
    assert bad_att.status == SignatureStatus.SIGNATURE_MISMATCH

    # REQ-002: uncertified fleet entry triggers drift; truncated digest rejected
    drifted = evaluate_fleet_lock(_load_json(deg / "fleet_drifted.lock.json"))
    assert drifted.drift_count == 1
    _assert_raises(
        FleetLockValidationError,
        lambda: evaluate_fleet_lock(_load_json(mut / "bad_digest_fleet.lock.json")),
        "bad digest fleet mutant",
    )
    _assert_raises(
        FleetLockValidationError,
        lambda: evaluate_fleet_lock(
            {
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
        ),
        "retired v0.1.0 legacy fleet lock mutant",
    )

    # REQ-003 / R6: snippet & secret blocked; rejected suppression active; guarded float
    snippet_sarif = _load_json(deg / "sarif_snippet_secret.sarif")
    _assert_raises(
        SarifValidationError,
        lambda: parse_sarif_report(snippet_sarif, 2_097_152),
        "snippet SEC-06 degraded",
    )
    secret_sarif = _load_json(work_lab / "fixtures" / "nominal" / "qa-11x-audit.sarif")
    synthetic_bearer = "Bearer " + "FAKE_TEST_ONLY_" + ("x" * 20)
    secret_sarif["runs"][0]["results"][0]["message"]["text"] = synthetic_bearer
    _assert_raises(
        SarifValidationError,
        lambda: parse_sarif_report(secret_sarif, 2_097_152),
        "bearer secret SEC-06 mutant",
    )
    rej_summary = parse_sarif_report(
        _load_json(deg / "sarif_rejected_suppression.sarif"), 2_097_152
    )
    assert rej_summary.suppression_count == 0
    assert rej_summary.high_count == 1

    _assert_raises(
        SarifValidationError,
        lambda: parse_sarif_report(_load_json(mut / "traversal_sarif.sarif"), 2_097_152),
        "SARIF SEC-PATH-01 traversal mutant",
    )
    _assert_raises(
        GovernancePayloadError,
        lambda: verify_compliance_manifest(
            _load_json(mut / "snippet_compliance_manifest.json")
        ),
        "compliance manifest SEC-06 snippet mutant",
    )
    _assert_raises(
        DuplicateJsonKeyError,
        lambda: loads_strict_json((mut / "duplicate_keys.badjson").read_text("utf-8")),
        "duplicate JSON key mutant",
    )


def _verify_cli_and_dockerhub_dry_run(work_lab: Path, tmp_dir: Path) -> None:
    nom = work_lab / "fixtures" / "nominal"
    deg = work_lab / "fixtures" / "degraded"
    mut = work_lab / "mutants"

    # REQ-005: hub_ingest_client --dry-run + --strip-snippets + duplicate key rejection
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = hub_ingest_client.main(
            [
                "--hub-url",
                "http://127.0.0.1:8080",
                "--repo-slug",
                "tecno-consultores/qa-11x-hub",
                "--attestation",
                str(nom / "pr_verdict_attestation.json"),
                "--sarif",
                str(deg / "sarif_snippet_secret.sarif"),
                "--fleet-lock",
                str(nom / "fleet.lock.json"),
                "--metadata",
                str(nom / "qa-11x-config.json"),
                "--compliance-manifest",
                str(nom / "bundle-manifest.json"),
                "--ci-gate",
                str(nom / "ci_gate_result.json"),
                "--strip-snippets",
                "--dry-run",
            ]
        )
    assert rc == 0
    raw_cli = buf.getvalue().strip()
    assert "\n" not in raw_cli, "hub_ingest_client output not single-line compact"
    assert "\x1b[" not in raw_cli, "hub_ingest_client output contains ANSI escapes"
    assert len(raw_cli.encode("utf-8")) <= 2048, "PASS hub_ingest_client JSON exceeded 2048 B"
    cli_out = json.loads(raw_cli)
    assert len(cli_out["results"]) == 6
    assert cli_out["results"][1]["stripped_snippets"] is True

    # QA-AI-TOKEN-ECON-01: doc budgets + bounded massive FAIL <= 8192 B
    assert (REPO_ROOT / "llms.txt").stat().st_size <= 4096, "llms.txt exceeds 4096 B"
    assert (REPO_ROOT / "AGENTS.md").stat().st_size <= 8192, "AGENTS.md exceeds 8192 B"
    many_res = [
        {"endpoint": f"/api/v1/ingest/{i}", "status": "\x1b[31mERROR\x1b[0m", "code": 422}
        for i in range(35)
    ]
    bounded_raw = hub_ingest_client.format_compact_output(
        "tecno-consultores/qa-11x-hub", many_res, limit=15, full=False
    )
    assert "\n" not in bounded_raw
    assert "\x1b[" not in bounded_raw
    assert len(bounded_raw.encode("utf-8")) <= 8192
    bounded_doc = json.loads(bounded_raw)
    assert bounded_doc["truncated"] is True
    assert bounded_doc["remaining"] == 20
    assert len(bounded_doc["results"]) == 15

    _assert_raises(
        hub_ingest_client.DuplicateJsonKeyError,
        lambda: hub_ingest_client.main(
            [
                "--hub-url",
                "http://127.0.0.1:8080",
                "--repo-slug",
                "tecno-consultores/qa-11x-hub",
                "--attestation",
                str(mut / "duplicate_keys.badjson"),
                "--dry-run",
            ]
        ),
        "hub_ingest_client duplicate JSON key",
    )

    # REQ-005: APP_ENV=production fails closed on placeholder vault/DB secrets
    _assert_raises(
        ValueError,
        lambda: validate_production_secrets(Settings(APP_ENV="production")),
        "production placeholder secrets",
    )

    # REQ-005 & REQ-006: hub-ingest.sh --dry-run + publicar-docker-hub.sh --dry-run & CI refusal
    fake_docker = tmp_dir / "fake-docker"
    fake_docker.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$*\"\n", encoding="utf-8")
    fake_docker.chmod(stat.S_IRWXU)
    env = {**os.environ, "HUB_DOCKER_BIN": str(fake_docker)}
    env.pop("CI", None)
    env.pop("GITHUB_ACTIONS", None)

    ingest_proc = subprocess.run(
        [
            str(REPO_ROOT / "scripts" / "hub-ingest.sh"),
            "--hub-url",
            "http://127.0.0.1:8080",
            "--repo-slug",
            "tecno-consultores/qa-11x-hub",
            "--sarif",
            str(deg / "sarif_snippet_secret.sarif"),
            "--strip-snippets",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert ingest_proc.returncode == 0, ingest_proc.stderr
    assert "--network none" in ingest_proc.stdout
    assert "--strip-snippets" in ingest_proc.stdout

    pub_dry = subprocess.run(
        [str(REPO_ROOT / "scripts" / "publicar-docker-hub.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert pub_dry.returncode == 0, pub_dry.stderr
    assert "linux/amd64,linux/arm64" in pub_dry.stdout
    assert "sinfallas/qa-11x-hub-api:1.2.1" in pub_dry.stdout
    assert "sinfallas/qa-11x-hub-web:1.2.1" in pub_dry.stdout
    assert "--push" not in pub_dry.stdout

    pub_ci = subprocess.run(
        [str(REPO_ROOT / "scripts" / "publicar-docker-hub.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        env={**env, "CI": "true"},
        check=False,
    )
    assert pub_ci.returncode == 2


def _verify_governance_files() -> None:
    # REQ-009: .qa-11x.json v3 enterprise, CALM 1.2 model, canonical tecno-consultores/* links
    cfg = _load_json(REPO_ROOT / ".qa-11x.json")
    assert cfg["schemaVersion"] == 3
    assert cfg["tier"] == "enterprise"
    assert cfg["ruleZeroEphemeralDocker"] is True
    assert cfg["governanceDocs"]["ROADMAP.md"] == "enabled"

    calm = _load_json(REPO_ROOT / "architecture" / "qa-11x-hub.calm.json")
    assert calm["metadata"][0]["qa-11x"]["version"] == "1.2.1"

    openapi = _load_json(REPO_ROOT / "docs" / "schemas" / "openapi-v1.json")
    assert openapi["x-qa-11x-contract-freeze"]["version"] == "1.2.1"
    assert "/api/v1/audit-log/checkpoint" in openapi["paths"]
    assert "/api/v1/trends/summary" in openapi["paths"]

    for readme_name in ("README.md", "README.es.md"):
        content = (REPO_ROOT / readme_name).read_text(encoding="utf-8")
        assert "github.com/sinfallas/qa-11x-" not in content
        assert "github.com/tecno-consultores/qa-11x-fleet-sync" in content


def _verify_h03_version_digest_sync() -> None:
    """H-03: Hub defaults (1.2.1 / 3.23.2) and prod Compose OCI digests stay synced."""
    assert HUB_VERSION == "1.2.1"
    saved = os.environ.pop("HUB_LATEST_QA11X_VERSION", None)
    try:
        assert Settings().hub_latest_qa11x_version == "3.23.2"
    finally:
        if saved is not None:
            os.environ["HUB_LATEST_QA11X_VERSION"] = saved
    repo_in = RepositoryCreate(slug="tecno-consultores/demo", display_name="Demo")
    assert repo_in.qa11x_version == "3.23.2"

    openapi = _load_json(REPO_ROOT / "docs" / "schemas" / "openapi-v1.json")
    repo_props = openapi["components"]["schemas"]["RepositoryCreate"]["properties"]
    assert repo_props["qa11x_version"]["default"] == "3.23.2"

    prod_compose = (REPO_ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    api_pin = (
        "sinfallas/qa-11x-hub-api:1.2.1@"
        "sha256:0954bfa0d13811d147894cea66f5d46b2ba77faefcbbb42a211ab674cab43f3b"
    )
    web_pin = (
        "sinfallas/qa-11x-hub-web:1.2.1@"
        "sha256:1c72f745f7327faac5fda074c3c556ad448e4948a7a908a57838371c5563e194"
    )
    assert api_pin in prod_compose
    assert web_pin in prod_compose
    assert "HUB_LATEST_QA11X_VERSION:-3.23.2" in prod_compose
    assert "1.0.0" not in prod_compose
    assert "3.21.0" not in prod_compose

    dev_compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "HUB_LATEST_QA11X_VERSION:-3.23.2" in dev_compose
    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "HUB_LATEST_QA11X_VERSION=3.23.2" in env_example


def main() -> int:
    """Run all embedded offline laboratory assertions with Zero-Footprint & <60s budget."""
    started = time.monotonic()
    before_hashes = _snapshot_tree_hashes(LAB_ROOT)

    with tempfile.TemporaryDirectory(prefix="qa-11x-hub-lab-") as tmp:
        tmp_path = Path(tmp)
        work_lab = tmp_path / "lab"
        shutil.copytree(LAB_ROOT / "fixtures", work_lab / "fixtures")
        shutil.copytree(LAB_ROOT / "mutants", work_lab / "mutants")

        _verify_virgin(work_lab)
        _verify_nominal(work_lab)
        _verify_degraded_and_mutants(work_lab)
        _verify_cli_and_dockerhub_dry_run(work_lab, tmp_path)
        _verify_governance_files()
        _verify_h03_version_digest_sync()

    after_hashes = _snapshot_tree_hashes(LAB_ROOT)
    elapsed = time.monotonic() - started
    assert before_hashes == after_hashes, "Zero-Footprint violated under tests/lab/"
    assert elapsed < 60.0, f"Offline lab exceeded 60s budget ({elapsed:.2f}s)"
    print(f"OK: qa-11x-hub offline lab PASSED in {elapsed:.2f}s (Zero-Footprint verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
