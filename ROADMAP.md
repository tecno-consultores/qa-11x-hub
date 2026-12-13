<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Master Living Roadmap (`ROADMAP.md`) — `qa-11x-hub`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** `qa-11x-hub` (`tecno-consultores/qa-11x-hub`)  
**Ecosystem Control Plane:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Architecture:** Self-hosted multi-tenant FastAPI + PostgreSQL 17 `FORCE RLS` (`NOBYPASSRLS`) + WORM SHA-256 ledger + KeyDB + Vue 3 governance portal (`0` source-code upload, `100%` local sovereignty)  
**Active Tier & Stacks:** `enterprise` · `fastapi`, `vue3`, `bash-scripts`

> **LIVING ROADMAP POLICY (Pattern A — Standard QA-11X):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so maintainers and AI agents always see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and its mirror `CHANGELOG.es.md`) and graduate it out of `ROADMAP.md` / `ROADMAP.es.md`.
> 3. **Delivered History (`v0.1.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope & Target Release | Priority, Wave & Dependencies | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 1** | `v0.2.0` — Interoperability P0, Zero-Source Hardening & Embedded Lab | P0 · Wave 2 · Deps: `qa-11x` (Wave 1), `qa-11x-fleet-sync` `v0.2.0` | ⏳ Pending | 0% |
| **Milestone 2** | `v0.3.0` — SARIF Deduplication, Metadata Compliance Ingestion & Token Revocation | P1 · Wave 2–3 · Deps: Milestone 1, `qa-11x-ci-adapters` `v0.2.0`, `qa-11x-compliance-bundle` `v0.2.0` | ⏳ Pending | 0% |
| **Milestone 3** | `v1.0.0` — Contract Freeze v1, Verifiable WORM Checkpoints & Ecosystem E2E | P2 · Wave 3 · Deps: Milestone 2, `qa-11x-lab` `E2E-01`/`E2E-02` | ⏳ Pending | 0% |

---

## ⏳ Milestone 1: `v0.2.0` — Interoperability P0, Zero-Source Hardening & Embedded Lab

### Deliverables

- [ ] Fix `pr_verdict_attestation.json` consumer compatibility (R1): allow `manifest_sha256: str | None` in `backend/src/qa_hub/domain/attestation.py` while keeping canonical SHA-256 and per-repository HMAC-SHA256 verification fail-closed (`schema_version: 1`).
- [ ] Migrate `backend/src/qa_hub/domain/fleet_lock.py` to canonical `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`, `manifest_sha256`, `certified_at`, `images[].{id, group, repo, tag, digest, platforms, certified, source_dir?}`) (R2), keeping legacy `fleet_version`/`status` fields accepted as deprecated for 1 minor release.
- [ ] Align `backend/src/qa_hub/domain/sarif.py` to the unified QA-11X SARIF v2.1.0 profile (R6): precedence `result.properties.severity > result.properties.security-severity > rule.properties > level`, 4 normalized severities (`CRITICAL|HIGH|MEDIUM|LOW`), guarded `float()` parsing, ignore suppressions with `status: "rejected"`, and preserve server-side `SEC-06` rejection of `snippet`/`contextRegion`/`contents`/`rendered` and secrets.
- [ ] Harden `scripts/hub_ingest_client.py` and `scripts/hub-ingest.sh` (`QA-GIT-MODE-01` `100755`): add `--strip-snippets` pre-POST sanitizer, reject duplicate JSON keys (`object_pairs_hook`), and add optional `--ca-bundle` TLS verification.
- [ ] Add `POST /api/v1/ingest/metadata` (Bearer + `Idempotency-Key`) to update `.qa-11x.json` (`schemaVersion: 3`) posture (`declared_tier`, `qa11x_version`, `stacks`) on existing repositories, and remove the 100-repository silent truncation in `dashboard_service.py` KPIs and JSON/CSV exports.
- [ ] Enforce runtime hardening: configure `client_max_body_size 3m;` in `frontend/nginx/default.conf` (matching `HUB_MAX_SARIF_BYTES = 2 MiB`), bump default `HUB_LATEST_QA11X_VERSION` from `3.20.0` to `3.20.1` in `docker-compose.yml`, activate KeyDB rate limiting on `401` auth failures and `/api/v1/ingest/*`, fail closed in `APP_ENV=production` on placeholder `HUB_VAULT_KEY`/`POSTGRES_PASSWORD` defaults, and isolate `/metrics` from unauthenticated exposure.
- [ ] Author `APPROVED` EARS feature specification (`docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md`), enable `"ROADMAP.md": "enabled"` in `.qa-11x.json` (`tier: "enterprise"`), fix `2` stale `github.com/sinfallas/qa-11x-*` links → `tecno-consultores/*`, and synchronize the unified `10`-repo Ecosystem block in `README.{md,es.md}`.
- [ ] Add local multi-arch (`linux/amd64` + `linux/arm64`) Docker Hub release workflow (`scripts/publicar-docker-hub.sh`, `make publish-docker-dry` / `make publish-docker` strictly local under `QA-GIT-GATE-01`; prerequisite: operator creates `sinfallas/qa-11x-hub-api` and `sinfallas/qa-11x-hub-web` repositories on Docker Hub), ship a digest-pinned `docker-compose.prod.yml` (`@sha256:`), and coordinate registration of both images in `qa-11x-fleet-sync/fleet-manifest.json`.
- [ ] Implement embedded offline laboratory in `tests/lab/` with `make qa-lab` (`< 60s`, `--network none`) and isolated `make qa-lab-live` (`QA_OFFLINE=1`, Compose `internal: true`).

### Exit Criteria

- `make qa-all` and `make qa-lab` (`< 60s` offline, `QA_MAX_CONCURRENT_CONTAINERS=1`, Zero-Footprint) pass cleanly inside digest-pinned non-root Docker.
- `make qa-lab-live` verifies real PG17 `FORCE RLS` (`NOBYPASSRLS`), WORM immutability, and KeyDB atomic idempotency/rate-limiting on an `internal: true` network (`QA_OFFLINE=1`).
- Backend and frontend maintain `>= 95%` line and branch coverage, `0` WCAG 2.1 AA violations (Dark/Light), and `0` STIG/OWASP/Trivy HIGH/CRITICAL findings.

---

## ⏳ Milestone 2: `v0.3.0` — SARIF Deduplication, Metadata Compliance Ingestion & Token Revocation

### Deliverables

- [ ] Deduplicate SARIF findings across scans using core `partialFingerprints` (SHA-256 `ruleId|uri|startLine`) and track `qa-11x-ignore` suppression aging per repository without storing source code (`SEC-06`).
- [ ] Add `POST /api/v1/ingest/compliance-manifest` (Bearer + `Idempotency-Key`) to ingest metadata-only `bundle-manifest.json` (`schema_version: 1`: `verdict`, `manifest_sha256`, optional `hmac_sha256`, resolved counts) from `qa-11x-compliance-bundle` with zero source-code transfer.
- [ ] Add `POST /api/v1/ingest/ci-gate` (Bearer + `Idempotency-Key`) to record `ci_gate_result.json` (`schema_version: "1.0.0"`) from `qa-11x-ci-adapters` and surface gate status in repository detail and compliance exports.
- [ ] Add minimal `owner`-scoped API token revocation (admin CLI command and minimal `POST /api/v1/tokens/{token_id}/revoke` endpoint with `Idempotency-Key` and WORM audit trail), preserving SHA-256 hashed-at-rest storage.

### Exit Criteria

- Karate Labs BDD suite verifies `Idempotency-Key` (`201`/`200`/`409`), RBAC (`403`), and OWASP OSHP headers across all new endpoints.
- `make qa-all`, `make qa-lab` (`< 60s`), and `make qa-lab-live` (`QA_OFFLINE=1`) pass with `0` regressions on R1, R2, and R6.

---

## ⏳ Milestone 3: `v1.0.0` — Contract Freeze v1, Verifiable WORM Checkpoints & Ecosystem E2E

### Deliverables

- [ ] Freeze OpenAPI v1 and versioned JSON Schemas for all `/api/v1/*` routes and ingestion envelopes with a formal 1-minor deprecation policy.
- [ ] Add verifiable WORM ledger checkpoint export (`GET /api/v1/audit-log/checkpoint`) exposing tenant `seq_num`, `latest_hash`, and canonical digest for offline auditor verification.
- [ ] Certify end-to-end cross-repo integration in `qa-11x-lab` `E2E-01` (`golden-chain-offline`, including opt-in `--with-live-hub`) and `E2E-02` (`adversarial-chain-fail-closed`) with Zero-Footprint confirmation.

### Exit Criteria

- `qa-11x-lab` `E2E-01` and `E2E-02` pass with `QA_MAX_CONCURRENT_CONTAINERS=1` and `0` mutations across sibling repositories.
- Release `v1.0.0` certified locally under `QA-GIT-GATE-01` (local `git commit` only; zero auto-`git push` or deploy CI).

---

## 🧪 Laboratory Design

### Structure & Execution Profile

- Embedded inside `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` — **zero separate `-lab` repository**.
- **`make qa-lab` (`< 60s`, default offline):** executes `verify_lab.py` in digest-pinned non-root `sinfallas/base-python-uv:3.15@sha256:...` with `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true` and `QA_MAX_CONCURRENT_CONTAINERS=1`, mounting fixtures `:ro` into `/tmp` and asserting Zero-Footprint. Covers domain validators (`attestation.py`, `sarif.py`, `fleet_lock.py`) and `hub-ingest.sh --dry-run`.
- **`make qa-lab-live` (separated opt-in profile):** boots isolated Compose (`internal: true`, `QA_OFFLINE=1`) to run live PG17 `FORCE RLS` (`NOBYPASSRLS`), WORM immutability, KeyDB idempotency/rate-limiting, and HTTP ingestion tests.

### Trimodal Fixtures

- **Virgin:** empty tenant with `0` registered repositories, empty WORM ledger, and clean executive summary (`merge_ready_pct: 0.0`).
- **Nominal:** registered repository with signed `pr_verdict_attestation.json` (`schema_version: 1`, `manifest_sha256: null`), clean SARIF v2.1.0 with `partialFingerprints`, real `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`), and `.qa-11x.json` (`schemaVersion: 3`).
- **Degraded:** SARIF containing `snippet` and `Bearer` secret (`SEC-06`), tampered HMAC signature (`422` + WORM rejection entry), drifted/uncertified `fleet.lock.json`, and SARIF suppression marked `status: "rejected"`.

### Adversarial Mutants & Regressions

- **Domain Mutants:** cross-tenant PG17 RLS read attempt (`NOBYPASSRLS`), `UPDATE`/`DELETE` on `audit_log_worm`, conflicting `Idempotency-Key` payload (`409`), `ingestor`/`auditor` privilege escalation (`403`), token passed in `argv`, and duplicate JSON keys.
- **Permanent Cross-Repo Regressions:** **R1** (`manifest_sha256: null` accepted in consumer repos), **R2** (native `qa-11x-fleet-sync` `fleet.lock.json` v1.0 ingested without HTTP 422), and **R6** (SARIF `status: "rejected"` counted as active finding, safe `float()`, pre-POST `--strip-snippets` + server-side `SEC-06` block).

---

## 🔗 Integration Contracts & Non-Regression

### Consumed Contracts

- **`pr_verdict_attestation.json`** (Owner: `qa-testing-blueprints`, `schema_version: 1`): canonical JSON + `attestation_sha256` + optional `hmac_sha256`; `manifest_sha256: str | null` (R1).
- **`*.sarif`** (Owner: `qa-testing-blueprints`, SARIF `2.1.0`): unified 4-level severity profile (`CRITICAL|HIGH|MEDIUM|LOW`), ignore `status: "rejected"`, `partialFingerprints`, zero source snippets (`SEC-06`) (R6).
- **`.qa-11x.json`** (Owner: `qa-testing-blueprints`, `schemaVersion: 3`): repository tier, stacks, and QA-11X version metadata (`v0.2.0`).
- **`dist/fleet.lock.json`** (Owner: `qa-11x-fleet-sync`, `schema_version: "1.0"`): `manifest_sha256`, `certified_at`, `images[]` with `certified` boolean (R2).
- **`ci_gate_result.json`** (Owner: `qa-11x-ci-adapters`, `schema_version: "1.0.0"`): escaped JSON CI gate summary (`v0.3.0`).
- **`bundle-manifest.json`** (Owner: `qa-11x-compliance-bundle`, `schema_version: 1`): metadata-only compliance verdict and digest summary (`v0.3.0`).

### Produced Contracts

- **HTTP REST API (`/api/v1/*`):** `/health`, `/api/v1/repositories` (`GET`/`POST`, `/{id}`, `/{id}/hmac-key`), `/api/v1/ingest/{attestation,sarif,fleet-lock}` (+ `metadata` in `v0.2.0`, `compliance-manifest`/`ci-gate` in `v0.3.0`), `/api/v1/dashboard/summary`, `/api/v1/exports/compliance?format=json|csv`, `/api/v1/audit-log` (+ `/verify-chain`, `/checkpoint` in `v1.0.0`), and minimal `/api/v1/tokens/{token_id}/revoke` (`v0.3.0`).
- **Rule Zero CLI (`scripts/hub-ingest.sh`):** executable (`100755`, `QA-GIT-MODE-01`) Docker wrapper computing deterministic `Idempotency-Key` headers with `--strip-snippets` and `0600` token loading.

### Compatibility & Non-Regression Rules

- **Zero Source-Code Upload (`SEC-06`):** Hub never accepts, stores, or transmits application source files, SARIF snippets, or unredacted secrets.
- **Rule Zero & Local Sovereignty (`QA-GIT-GATE-01`):** all execution runs in digest-pinned non-root Docker (`0` `docker.sock`, `QA_MAX_CONCURRENT_CONTAINERS=1`); CI runs verification suites only and never pushes or deploys.
- **Additive Schema Evolution:** existing `schema_version` integer/string types remain frozen; legacy `fleet.lock.json` shape stays supported as deprecated for 1 minor release.

---

## 🚫 Out of Scope / Non-Goals

- **Full OSCAL parser or duplicate VEX engine:** owned exclusively by `qa-11x-compliance-bundle`; `qa-11x-hub` ingests only lightweight metadata from `bundle-manifest.json`.
- **SaaS user management, SSO/OIDC, or web admin user CRUD:** `qa-11x-hub` remains a lean self-hosted portal backed by tenant-scoped hashed API tokens and service-layer RBAC.
- **Source-code hosting, binary blob storage, or remote scanner orchestration:** Hub aggregates signed QA-11X metadata only (`SEC-06`).
- **New MCP tools in `@sinfallas/mcp-qa-11x`:** the core 20 canonical MCP tools and `_budgets.py` limits remain untouched.
- **Automated CI deployment, container publish, or `git push` workflows:** prohibited by `QA-GIT-GATE-01`.
