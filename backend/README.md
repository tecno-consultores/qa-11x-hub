<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `sinfallas/qa-11x-hub-api` — Multi-Tenant FastAPI Control Plane Image

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

## Overview

Multi-arch (`linux/amd64`, `linux/arm64`) hardened FastAPI runtime for `qa-11x-hub`. Built from digest-pinned `sinfallas/base-python-uv:3.15@sha256:...` with locked `--require-hashes --only-binary :all:` wheel installation and zero build toolchain in the final stage.

## Security & Runtime Invariants

- **Non-Root UID:** Runs strictly as `USER 10001:10001` (`HOME=/tmp`, `PYTHONDONTWRITEBYTECODE=1`).
- **Reverse-Proxy IP Isolation:** Launches `uvicorn` with `--proxy-headers --forwarded-allow-ips "${HUB_FORWARDED_ALLOW_IPS:-172.16.0.0/12,10.0.0.0/8,127.0.0.1}"` so KeyDB rate limits (`429`) enforce real client IPs behind trusted proxies without trusting arbitrary internet headers.
- **Zero Source-Code Storage (`SEC-06`):** Rejects SARIF snippets/context regions and private keys (`HTTP 422`), enforces PG17 `FORCE ROW LEVEL SECURITY` (`NOSUPERUSER NOBYPASSRLS`), WORM SHA-256 hash-chained audit logs, and direct fail-closed offline Cosign verification when a repository registers `cosign_public_key_pem`.
- **Healthcheck:** Built-in HTTP probe against `http://127.0.0.1:8000/health`.

## Local Build & Verification (Rule Zero)

```bash
# Run offline unit, lint, migration, and mutation suites (from repo root)
make qa-lint-backend qa-unit-backend qa-mutation qa-integration

# Local multi-arch dry-run validation (QA-GIT-GATE-01: zero auto-push)
./scripts/publicar-docker-hub.sh --dry-run
```
