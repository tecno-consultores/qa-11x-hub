#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Python 3.15 stdlib ingestion client invoked inside Rule Zero Docker by hub-ingest.sh."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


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


def _deterministic_idempotency_key(repo_slug: str, endpoint: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(f"{repo_slug}|{endpoint}|{canonical}".encode()).hexdigest()
    return f"hub-{digest[:48]}"


def _post_artifact(
    hub_url: str,
    endpoint: str,
    token: str,
    body: dict[str, Any],
    dry_run: bool,
) -> dict[str, Any]:
    idem_key = _deterministic_idempotency_key(str(body["repo_slug"]), endpoint, body)
    target_url = f"{hub_url.rstrip('/')}{endpoint}"
    if dry_run:
        return {"dry_run": True, "url": target_url, "idempotency_key": idem_key}

    data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        target_url,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Idempotency-Key": idem_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8")
            return {"status": resp.status, "idempotency_key": idem_key, "response": json.loads(raw)}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} on {endpoint}: {err_body}") from exc


def _load_json_file(file_path: str) -> dict[str, Any]:
    parsed = json.loads(Path(file_path).read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in '{file_path}'")
    return parsed


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hub-ingest",
        description="Push QA-11X attestations, SARIF v2.1.0, and fleet.lock.json to qa-11x-hub.",
    )
    parser.add_argument("--hub-url", required=True, help="Base URL of qa-11x-hub")
    parser.add_argument("--repo-slug", required=True, help="Repository slug (<org>/<repo>)")
    parser.add_argument("--attestation", default="", help="Path to pr_verdict_attestation.json")
    parser.add_argument("--sarif", default="", help="Path to SARIF v2.1.0 JSON file")
    parser.add_argument("--fleet-lock", default="", help="Path to fleet.lock.json")
    parser.add_argument("--token-file", default="", help="Path to 0600 file containing API token")
    parser.add_argument("--dry-run", action="store_true", help="Compute deterministic keys without HTTP POST")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute ingestion for all provided artifact paths."""
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    if not args.hub_url.startswith(("http://", "https://")):
        raise ValueError("hub-url must start with http:// or https://")

    artifacts: list[tuple[str, str, str]] = [
        (args.attestation, "/api/v1/ingest/attestation", "attestation"),
        (args.sarif, "/api/v1/ingest/sarif", "sarif"),
        (args.fleet_lock, "/api/v1/ingest/fleet-lock", "fleet_lock"),
    ]
    selected = [(p, ep, key) for p, ep, key in artifacts if p]
    if not selected:
        raise ValueError("At least one artifact (--attestation, --sarif, or --fleet-lock) is required")

    token = "dry-run-placeholder" if args.dry_run else _load_token(args.token_file or None)
    results = []
    for path_str, endpoint, field_key in selected:
        payload = {"repo_slug": args.repo_slug, field_key: _load_json_file(path_str)}
        results.append(_post_artifact(args.hub_url, endpoint, token, payload, args.dry_run))
    print(json.dumps({"repo_slug": args.repo_slug, "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"hub-ingest error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
