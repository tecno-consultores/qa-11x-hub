#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Python 3.15 stdlib ingestion client invoked inside Rule Zero Docker by hub-ingest.sh."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_FORBIDDEN_SNIPPET_KEYS = frozenset({"snippet", "contextRegion", "contents", "rendered"})
_COSIGN_CAPABLE_KEYS = frozenset({"attestation", "fleet_lock", "manifest"})
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
DEFAULT_JSON_LIMIT = 20


def _strip_ansi_obj(value: Any) -> Any:
    if isinstance(value, str):
        return _ANSI_RE.sub("", value)
    if isinstance(value, dict):
        return {k: _strip_ansi_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_strip_ansi_obj(item) for item in value]
    return value


def format_compact_output(
    repo_slug: str,
    results: list[dict[str, Any]],
    *,
    limit: int = DEFAULT_JSON_LIMIT,
    full: bool = False,
) -> str:
    """Format compact, ANSI-free, bounded JSON output (QA-AI-TOKEN-ECON-01)."""
    truncated = not full and limit > 0 and len(results) > limit
    payload: dict[str, Any] = {
        "repo_slug": repo_slug,
        "count": len(results),
        "results": results[:limit] if truncated else results,
    }
    if truncated:
        payload["truncated"] = True
        payload["remaining"] = len(results) - limit
    cleaned = _strip_ansi_obj(payload)
    return _ANSI_RE.sub("", json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False))


class DuplicateJsonKeyError(ValueError):
    """Raised when an input artifact JSON contains duplicate object keys."""


@dataclass(frozen=True, slots=True)
class PostOptions:
    """Bundled HTTP transport options for artifact ingestion."""

    hub_url: str
    token: str
    dry_run: bool
    ssl_context: ssl.SSLContext | None


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise DuplicateJsonKeyError(f"Duplicate JSON key detected: '{key}'")
        result[key] = val
    return result


def _load_strict_json_file(file_path: str) -> dict[str, Any]:
    raw_text = Path(file_path).read_text(encoding="utf-8")
    parsed = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in '{file_path}'")
    return parsed


def strip_sarif_snippets(node: Any) -> Any:
    """Recursively strip forbidden source-code fields (SEC-06) before SARIF upload."""
    if isinstance(node, dict):
        return {
            key: strip_sarif_snippets(val)
            for key, val in node.items()
            if key not in _FORBIDDEN_SNIPPET_KEYS
        }
    if isinstance(node, list):
        return [strip_sarif_snippets(item) for item in node]
    return node


def _load_token(token_file: str | None) -> str:
    env_token = os.environ.get("HUB_API_TOKEN", "").strip()
    if env_token:
        return env_token
    if not token_file:
        raise ValueError("Provide HUB_API_TOKEN env var or --token-file (mode 0600)")
    path = Path(token_file)
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise PermissionError(
            f"Token file '{token_file}' has insecure permissions {oct(mode)}; require 0600"
        )
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"Token file '{token_file}' is empty")
    return token


def _build_ssl_context(ca_bundle: str) -> ssl.SSLContext | None:
    if not ca_bundle:
        return None
    bundle_path = Path(ca_bundle)
    if not bundle_path.is_file():
        raise ValueError(f"CA bundle file not found: '{ca_bundle}'")
    return ssl.create_default_context(cafile=str(bundle_path))


def _deterministic_idempotency_key(
    repo_slug: str, endpoint: str, payload: dict[str, Any]
) -> str:
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    digest = hashlib.sha256(f"{repo_slug}|{endpoint}|{canonical}".encode()).hexdigest()
    return f"hub-{digest[:48]}"


def _post_artifact(
    opts: PostOptions,
    endpoint: str,
    body: dict[str, Any],
    *,
    stripped_snippets: bool = False,
    cosign_header_b64: str | None = None,
) -> dict[str, Any]:
    idem_body = {**body, "_cosign_header": cosign_header_b64} if cosign_header_b64 else body
    idem_key = _deterministic_idempotency_key(str(body["repo_slug"]), endpoint, idem_body)
    target_url = f"{opts.hub_url.rstrip('/')}{endpoint}"
    if opts.dry_run:
        res: dict[str, Any] = {
            "dry_run": True,
            "url": target_url,
            "idempotency_key": idem_key,
        }
        if stripped_snippets:
            res["stripped_snippets"] = True
        if cosign_header_b64:
            res["cosign_bundle_attached"] = True
        return res

    data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {opts.token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Idempotency-Key": idem_key,
    }
    if cosign_header_b64:
        headers["X-QA11X-Cosign-Bundle"] = cosign_header_b64
    req = urllib.request.Request(
        target_url,
        data=data,
        method="POST",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(  # noqa: S310
            req, timeout=30, context=opts.ssl_context
        ) as resp:
            raw = resp.read().decode("utf-8")
            return {
                "status": resp.status,
                "idempotency_key": idem_key,
                "response": json.loads(raw, object_pairs_hook=_reject_duplicate_keys),
            }
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} on {endpoint}: {err_body}") from exc


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hub-ingest",
        description="Push signed QA-11X governance artifacts to qa-11x-hub (zero source code).",
    )
    parser.add_argument("--hub-url", required=True, help="Base URL of qa-11x-hub")
    parser.add_argument("--repo-slug", required=True, help="Repository slug (<org>/<repo>)")
    parser.add_argument("--attestation", default="", help="Path to pr_verdict_attestation.json")
    parser.add_argument("--sarif", default="", help="Path to SARIF v2.1.0 JSON file")
    parser.add_argument("--fleet-lock", default="", help="Path to fleet.lock.json")
    parser.add_argument("--metadata", default="", help="Path to .qa-11x.json v3 metadata")
    parser.add_argument("--qa11x-version", default="", help="Optional QA-11X version for --metadata")
    parser.add_argument("--compliance-manifest", default="", help="Path to bundle-manifest.json")
    parser.add_argument("--ci-gate", default="", help="Path to ci_gate_result.json")
    parser.add_argument(
        "--cosign-bundle",
        default="",
        help="Optional detached .cosign.bundle sidecar sent via X-QA11X-Cosign-Bundle",
    )
    parser.add_argument(
        "--strip-snippets",
        action="store_true",
        help="Strip SARIF snippet/contextRegion/contents/rendered before POST (SEC-06)",
    )
    parser.add_argument("--ca-bundle", default="", help="Path to custom TLS CA bundle PEM")
    parser.add_argument("--token-file", default="", help="Path to 0600 file containing API token")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate files and compute deterministic keys without HTTP POST",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_JSON_LIMIT,
        help="Max results in JSON stdout (default: 20; 0=unlimited)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Disable --limit truncation in JSON stdout",
    )
    return parser.parse_args(argv)


def _select_artifacts(args: argparse.Namespace) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = [
        (args.attestation, "/api/v1/ingest/attestation", "attestation"),
        (args.sarif, "/api/v1/ingest/sarif", "sarif"),
        (args.fleet_lock, "/api/v1/ingest/fleet-lock", "fleet_lock"),
        (args.metadata, "/api/v1/ingest/metadata", "metadata"),
        (args.compliance_manifest, "/api/v1/ingest/compliance-manifest", "manifest"),
        (args.ci_gate, "/api/v1/ingest/ci-gate", "ci_gate"),
    ]
    return [(path, ep, key) for path, ep, key in candidates if path]


def _load_cosign_header(bundle_path: str) -> str | None:
    if not bundle_path:
        return None
    bundle_doc = _load_strict_json_file(bundle_path)
    canonical = json.dumps(
        bundle_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return base64.b64encode(canonical).decode("ascii")


def _build_payload(
    args: argparse.Namespace,
    path_str: str,
    field_key: str,
    attach_cosign: bool = False,
) -> tuple[dict[str, Any], bool]:
    raw_bytes = Path(path_str).read_bytes()
    doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(doc, dict):
        raise ValueError(f"Expected JSON object in '{path_str}'")
    stripped = False
    if field_key == "sarif" and args.strip_snippets:
        doc = strip_sarif_snippets(doc)
        stripped = True
    payload: dict[str, Any] = {"repo_slug": args.repo_slug, field_key: doc}
    if attach_cosign and field_key in _COSIGN_CAPABLE_KEYS:
        payload["cosign_payload_b64"] = base64.b64encode(raw_bytes).decode("ascii")
    if field_key == "metadata" and args.qa11x_version:
        payload["qa11x_version"] = args.qa11x_version
    return payload, stripped


def main(argv: list[str] | None = None) -> int:
    """Execute ingestion for all provided artifact paths."""
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    if not args.hub_url.startswith(("http://", "https://")):
        raise ValueError("hub-url must start with http:// or https://")

    selected = _select_artifacts(args)
    if not selected:
        raise ValueError(
            "At least one artifact (--attestation, --sarif, --fleet-lock, --metadata, "
            "--compliance-manifest, or --ci-gate) is required"
        )

    ssl_ctx = _build_ssl_context(args.ca_bundle)
    cosign_header = _load_cosign_header(args.cosign_bundle)
    token = "dry-run-placeholder" if args.dry_run else _load_token(args.token_file or None)
    opts = PostOptions(
        hub_url=args.hub_url,
        token=token,
        dry_run=args.dry_run,
        ssl_context=ssl_ctx,
    )
    results = []
    for path_str, endpoint, field_key in selected:
        use_cosign = bool(cosign_header and field_key in _COSIGN_CAPABLE_KEYS)
        payload, stripped = _build_payload(
            args, path_str, field_key, attach_cosign=use_cosign
        )
        results.append(
            _post_artifact(
                opts,
                endpoint,
                payload,
                stripped_snippets=stripped,
                cosign_header_b64=cosign_header if use_cosign else None,
            )
        )
    print(
        format_compact_output(
            args.repo_slug,
            results,
            limit=int(args.limit),
            full=bool(args.full),
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"hub-ingest error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
