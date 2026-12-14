<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

All notable changes to `qa-11x-hub` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Bilingual community governance files ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).

## [0.1.0] - 2026-12-13

### Added
- **Multi-Tenant FastAPI Backend (`backend/`):**
  - PostgreSQL 17 schema (Alembic + SQLAlchemy 2 Async ORM parity) with dedicated `app_runtime_user` (`NOSUPERUSER NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY` on all multi-tenant tables (`tenants`, `api_tokens`, `repositories`, `attestations`, `sarif_reports`, `audit_log_worm`), SQLAlchemy `after_begin` tenant context pinning, and `WITH (security_invoker = true)` executive views.
  - Append-only WORM audit ledger (`audit_log_worm`) protected by `BEFORE UPDATE OR DELETE` triggers, `BIGINT seq_num`, `pg_advisory_xact_lock`, and SHA-256 `prev_hash` → `entry_hash` verification (`/api/v1/audit-log/verify-chain`).
  - FIPS-aligned AES-256-GCM secret vault (`security/vault.py`) with `HUB_VAULT_KEY`, tenant AAD, key rotation, and `bytearray` zeroization.
  - Service-layer RBAC (`owner` | `auditor` | `ingestor`), atomic KeyDB + PG17 `Idempotency-Key` guard (`201`/`200` replay / `409 Conflict`), OWASP OSHP headers, and token log redaction (`SEC-06`).
  - Exact 1:1 `pr_verdict_attestation.json` canonicalization and SHA-256 / HMAC-SHA256 verification (`VERIFIED_HMAC`, `VERIFIED_SHA256_ONLY`, `SIGNATURE_MISMATCH` → `422` + WORM log, `INVALID_SCHEMA`), SARIF v2.1.0 zero-source-code ingestion, `fleet.lock.json` drift tracking, dashboard summary KPIs, and JSON/CSV compliance exports (with CSV formula-injection neutralization).
- **Executive Governance Frontend (`frontend/`):**
  - Vue 3 + TypeScript + Vite dashboard styled with the QA-11X DevSecOps Design System (default dark theme `[data-theme="dark"]` + full light theme `[data-theme="light"]` WCAG 2.1 AA parity, zero external fonts, zero `v-html`, zero orphan `.vue` components).
  - In-memory API token authentication (never persisted in `localStorage`), KPI cards, filterable multi-repo table, dual auto-refresh + explicit `[ 🔄 Refrescar ]`, JSON/CSV exports, and repository detail view with attestation history, SARIF trends, suppressions, and WORM chain verification.
  - Hardened `nginxinc/nginx-unprivileged:1.27-alpine` reverse proxy with strict OWASP OSHP headers (CSP without `unsafe-inline`, HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`).
- **Rule Zero Local Ingest CLI (`scripts/hub-ingest.sh`):**
  - Executable (`100755`) Docker wrapper running a Python 3.15 stdlib client with deterministic `Idempotency-Key` derivation and `0600`/env token loading (never in `argv`).
- **FINOS CALM Architecture & QA-11X Enterprise Certification:**
  - `architecture/qa-11x-hub.calm.json` declaring 5 nodes, 4 relationships, and 7 mandatory QA-11X controls.
  - Full Rule Zero Docker QA pyramid: `ruff` (`CC <= 5`), `mypy --strict`, Pytest (`>= 95%` lines & branches), real PG17 RLS/WORM integration tests, ESLint/Prettier/`vue-tsc`, Vitest (`>= 95%`), Playwright Screenplay + `@axe-core/playwright` (dark & light `0` WCAG violations), Karate Labs BDD contracts, and ShellCheck/`shfmt`/BATS/`kcov`.
  - Test-only `.github/workflows/ci.yml` (`QA-GIT-GATE-01`, SHA-40 pinned actions, `contents: read`, `persist-credentials: false`).
