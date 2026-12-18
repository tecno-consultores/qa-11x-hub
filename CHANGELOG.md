<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

All notable changes to `qa-11x-hub` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.1] - 2026-12-18

### Added
- **Wave 5.5 Stabilization (`v1.2.1`, `C-02`, `H-03`, `H-04`, `M-05`, `M-07`, `L-02`):**
  - Enabled direct fail-closed server-side Cosign verification (zero extra DB column), `.hmac` verification on `fleet.lock.json`, curve-matched DSSE hash selection, and retired `LegacyFleetLockSchema` (`C-02`).
  - Hardened production deployment (`docker-compose.prod.yml` KeyDB ACL + `internal: true`, `frontend/Dockerfile` non-root `USER 101` + `read_only`, `uvicorn --proxy-headers`, Nginx `429` test, `+6` Karate v1.2.0 scenarios, live PG17 RLS & Playwright `TrendsPanel` SVG/360px tests) (`H-04`).
  - Activated L08 Mutation Testing (`mutmut` `qa-mutation` target + `backend/tests/test_mutation_hardening.unit.py`, **`MSI=92.32%`** across `cosign.py`, `attestation.py`, `rbac.py`), added `lefthook.yml`, `.agents/boundaries.json`, bilingual `{backend,frontend}/README.{md,es.md}`, CALM `QA-11X v3.23`, and `--json`/`--limit`/`--full` on `scripts/hub-ingest.sh` (`53/53` Pytest `98.41%`, `12/12` BATS `99.12%` kcov, `qa-lab` `0.05s`, Graphify AST `2,052` nodes / `0` violations).
- **Mandate #5 — Strict AI Token Economy (`QA-AI-TOKEN-ECON-01`, `scripts/hub_ingest_client.py`, `tests/lab/verify_lab.py`):**
  - Switched `hub_ingest_client.py` stdout to compact minified, ANSI-free JSON (`PASS <= 2 KB`) with bounded `results` truncation (`--limit` default `20`, `--full` opt-in, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`).
  - Added automated offline `QA-AI-TOKEN-ECON-01` assertions (`PASS <= 2 KB`, massive `FAIL <= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) to `tests/lab/verify_lab.py`.

## [1.2.0] - 2026-12-16

### Added
- **Graduated Wave 5 Milestone (`v1.2.0`) — Time-Series Trend Analytics, Consumer-First Mutation Ingestion & Pure-Python Server-Side Cosign Verification (`SPEC-HUB-V120-TRENDS-COSIGN` `REQ-001`–`REQ-006`):**
  - **Consumer-First Mutation Ingestion (`I1`, `REQ-001`):** Extended `CiGateResultSchema` (`backend/src/qa_hub/domain/governance.py`, keeping `extra="forbid"` and `schema_version: "1.0.0"`) and `CiGateRun` with strictly optional additive `mutation_msi_pct` (`0..100`) and `mutation_mode` (`full` | `incremental`) preserving `100%` backward compatibility with `v1.0.0` payloads.
  - **PostgreSQL 17 Alembic Migration `20261216_0003` (`REQ-002`):** Added strictly additive nullable columns (`repositories.cosign_public_key_pem`, `attestations.{cosign_status,cosign_bundle_sha256}`, `compliance_manifests.{cosign_status,cosign_bundle_sha256}`, `ci_gate_runs.{mutation_msi_pct,mutation_mode}`, `sarif_findings.resolved_at`), append-only tenant-isolated `fleet_snapshots` table (`ENABLE` + `FORCE ROW LEVEL SECURITY` + `CREATE INDEX CONCURRENTLY`, `11/11` RLS tables), and additive `v_tenant_repository_posture` columns — certified with `alembic check` (`0` drift) and `Squawk` PG17 Gate 7 (`0` active `HIGH` lock hazards).
  - **Pure-Python Server-Side Cosign Verification (`REQ-003`):** Added `backend/src/qa_hub/domain/cosign.py` (`cryptography` ECDSA/Ed25519 + DSSE, `0` subprocesses, `0` external network/Rekor calls), `POST /api/v1/repositories/{repo_id}/cosign-key` (rejecting `PRIVATE KEY` with `HTTP 422` `SEC-06`), detached `X-QA11X-Cosign-Bundle` / `cosign_bundle` verification on `/api/v1/ingest/{attestation,compliance-manifest,fleet-lock}` (`VERIFIED_COSIGN` or fail-closed `HTTP 422` `INVALID_COSIGN` + WORM rejection log), and `--cosign-bundle` support in `scripts/hub-ingest.sh` (`100755`, `QA-CLI-DUAL-UX-01`) and `scripts/hub_ingest_client.py`.
  - **Read-Only Tenant-Isolated Trend APIs (`REQ-004`):** Added `GET /api/v1/trends/{summary,sarif-mttr,coverage-msi,fleet-drift}?window=30d|90d|180d[&repo_id=...]` enforcing PG17 `FORCE RLS` (`404` on cross-tenant `repo_id`, `422` on invalid `window`, `0` source code) with exact `sarif_findings.resolved_at` MTTR calculation, coverage+MSI curves, historical `fleet_drift_count`, and Cosign vs HMAC verification counts.
  - **Zero-CDN Pure-SVG Vue 3 Executive Trends & Cosign Badge (`REQ-005`):** Added `TrendSparkChart.vue` (`<svg role="img" aria-label>` + accessible data-table toggle, zero inline `style`, zero `v-html`, zero CDN) and `TrendsPanel.vue` (`30d`/`90d`/`180d` window toggles) wired into `DashboardView.vue` and `RepoDetailView.vue`, plus **Cosign Verified** badges (`getCosignBadge`) and MSI mutation columns — certified with `0` WCAG 2.1 AA violations in Dark & Light themes (`Playwright + Axe` at `1280x720`), `0` orphan `.vue` components (`9` checked), and `0` orphan API endpoints (`23` routes ↔ `11` UI calls).
  - **Contract Freeze & Image Rotation (`REQ-006`):** Regenerated `docs/schemas/openapi-v1.json` (`1.2.0`, `21` paths, additive-only), updated `architecture/qa-11x-hub.calm.json` (`1.2.0`), rotated `sinfallas/base-python-uv:3.15` to `@sha256:b7b2fe03...` (`squawk`/`cosign`/`zizmor`), and passed full 11X suite (`98.20%` backend branch cov, `95.98%` frontend branch cov, `99.07%` Bash kcov, Karate `5/5`, Playwright+Axe `2/2`, live PG17 RLS + `verify_lab.py` `0.04s`).

## [1.0.0] - 2026-12-15

### Added
- **Graduated Milestone 3 (`v1.0.0`) — Contract Freeze v1, Verifiable WORM Checkpoints & Ecosystem Certification (`SPEC-ECOSYSTEM-WAVE3-STEP12-V100-FREEZE` `REQ-002`):**
  - Added tenant-scoped PG17 `FORCE RLS` WORM checkpoint endpoint `GET /api/v1/audit-log/checkpoint` (`AuditCheckpointOut`, `schema_version: "1.0.0"`, `seq_num`, `entry_count`, `latest_hash`, canonical SHA-256 `checkpoint_sha256`, `generated_at_utc`) for offline auditor verification, wired end-to-end into Vue 3 `DashboardView.vue` and `apiClient.ts` (`fetchWormCheckpoint`, `0` orphan API endpoints).
  - Froze canonical OpenAPI v1 contract (`docs/schemas/openapi-v1.json`, `16` paths, `32` schemas, `1-minor-additive-only` deprecation policy) guarded by `backend/tests/test_v100_contracts.unit.py` and embedded `tests/lab/verify_lab.py`.
  - Bumped backend, frontend, FINOS CALM `architecture/qa-11x-hub.calm.json`, `scripts/publicar-docker-hub.sh`, and `docker-compose.prod.yml` defaults to `1.0.0` (`HUB_LATEST_QA11X_VERSION=3.21.0`), upgraded `backend/Dockerfile` and `frontend/Dockerfile` to zero-QEMU `FROM --platform=$BUILDPLATFORM` hash-verified multi-arch builds, and published multi-arch (`linux/amd64`, `linux/arm64`) `sinfallas/qa-11x-hub-api:1.0.0@sha256:771235798ae6dbb94f2740a26151ed2b8bf9d8de9eb476088453b26a68934492` and `sinfallas/qa-11x-hub-web:1.0.0@sha256:6c09185cd44f1fef37a17e0a6bb0e035770649c934d69ab62f410d655340a969` to Docker Hub.

## [0.3.0] - 2026-12-14

### Added
- **Graduated Milestone 1 (`v0.2.0`) — Interoperability P0, Zero-Source Hardening & Embedded Lab:**
  - `R1` compatibility in `backend/src/qa_hub/domain/attestation.py`, ORM models, and Alembic migration `20261214_0002`: accepts `manifest_sha256: str | None` (`64-hex` lowercase when non-null) and nullable `diff_coverage` percentages while keeping canonical SHA-256 and Vault HMAC-SHA256 verification fail-closed (HTTP `422` + WORM rejection log).
  - `R2` migration in `backend/src/qa_hub/domain/fleet_lock.py`: ingests canonical `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`, `manifest_sha256`, `certified_at`, `images[].{id, group, repo, tag, digest, platforms, certified, source_dir?}`) while keeping legacy `fleet_version`/`status` fields accepted as deprecated for `1` minor release.
  - `R6` SARIF v2.1.0 alignment in `backend/src/qa_hub/domain/sarif.py`: unified 4-level severity precedence (`CRITICAL|HIGH|MEDIUM|LOW`, mapping `INFO -> LOW`), guarded finite `float()` parsing, ignoring suppressions with `status: "rejected"`, and shared `SEC-06` rejection (`backend/src/qa_hub/domain/_sec06.py`) of source snippets and secret patterns.
  - New `POST /api/v1/ingest/metadata` endpoint (Bearer + `Idempotency-Key` + PG17 `FORCE RLS` + WORM) updating `.qa-11x.json` v3 posture (`declared_tier`, `qa11x_version`, `stacks`), and removal of the `100`-repository silent truncation in `backend/src/qa_hub/services/dashboard_service.py` KPIs and JSON/CSV compliance exports.
  - CLI and runtime hardening: `scripts/hub_ingest_client.py` + `scripts/hub-ingest.sh` (`100755`) with `--strip-snippets`, duplicate JSON key rejection (`object_pairs_hook`), and `--ca-bundle` TLS; ASGI `StrictJsonBodyMiddleware` rejecting duplicate JSON keys; `client_max_body_size 3m;` and `/metrics` `404` in `frontend/nginx/default.conf`; owner-only `/metrics` isolation in FastAPI; KeyDB rate limiting (`HTTP 429` + `Retry-After` + OSHP) on `401` auth failures and `/api/v1/ingest/*`; `HUB_LATEST_QA11X_VERSION=3.20.1`; fail-closed `APP_ENV=production` secret guard.
  - Local multi-arch (`linux/amd64,linux/arm64`) Docker Hub release workflow (`scripts/publicar-docker-hub.sh` mode `100755`, `make publish-docker-dry` / `make publish-docker` strictly local under `QA-GIT-GATE-01`, zero CI push) and digest-pinned `docker-compose.prod.yml` (`@sha256:`). *Operator note: live Docker Hub publication of `sinfallas/qa-11x-hub-api` and `sinfallas/qa-11x-hub-web` requires manual operator repository creation on Docker Hub and local `make publish-docker`.*
  - Embedded offline lab (`tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}`, `make qa-lab` `< 60s` `--network none` Zero-Footprint) and isolated live Compose lab (`tests/lab/verify_lab_live.py`, `docker-compose.lab-live.yml`, `make qa-lab-live`, `QA_OFFLINE=1`, `internal: true`).
  - `APPROVED` EARS specification [`docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md`](docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md), `"ROADMAP.md": "enabled"` in `.qa-11x.json`, updated CALM `1.2` model, fixed `2` stale `tecno-consultores/*` links, and unified `10`-repository Ecosystem block in `README.{md,es.md}`.
- **Graduated Milestone 2 (`v0.3.0`) — SARIF Deduplication, Metadata Compliance Ingestion & Token Revocation:**
  - Cross-scan SARIF deduplication via `partialFingerprints.primaryLocationLineHash` (with deterministic `SHA-256(ruleId|uri|startLine)` fallback) and `qa-11x-ignore` suppression aging tracking in `sarif_findings` (PG17 `FORCE RLS`, `0` source code) surfaced in `RepoDetailView.vue`.
  - `POST /api/v1/ingest/compliance-manifest` (Bearer + `Idempotency-Key` + WORM) verifying canonical `manifest_sha256` and optional Vault `hmac_sha256` on metadata-only `bundle-manifest.json` (`schema_version: 1`, `0` source code) stored in `compliance_manifests`.
  - `POST /api/v1/ingest/ci-gate` (Bearer + `Idempotency-Key` + WORM) recording `ci_gate_result.json` (`schema_version: "1.0.0"`) in `ci_gate_runs` and surfacing CI gate posture in repository detail and JSON/CSV compliance exports.
  - Owner-scoped API token revocation via `POST /api/v1/tokens/{token_id}/revoke` (Bearer `owner` + `Idempotency-Key` + WORM) and `python3 -m qa_hub.bootstrap revoke-token`, preserving SHA-256 hashed-at-rest storage.
  - Co-evolved full 11X test pyramid (`pytest >= 95%`, PG17 10-table RLS integration, Vitest `>= 95%`, Playwright+Axe Dark/Light WCAG 2.1 AA, Karate BDD `201`/`200`/`409`/`403`/OSHP, BATS + rootless `kcov >= 95%`) with literal `REQ-001`..`REQ-009` traceability.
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
