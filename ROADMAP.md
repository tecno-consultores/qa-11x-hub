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
> 3. **Delivered History (`v0.1.0`, `v0.2.0`, `v0.3.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope & Target Release | Priority, Wave & Dependencies | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 3** | `v1.0.0` — Contract Freeze v1, Verifiable WORM Checkpoints & Ecosystem E2E | P2 · Wave 3 · Deps: `v0.2.0`–`v0.3.0` (graduated), `qa-11x-lab` `E2E-01`/`E2E-02` | ⏳ Pending | 0% |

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

- Embedded inside `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py,verify_lab_live.py}` — **zero separate `-lab` repository**.
- **`make qa-lab` (`< 60s`, default offline):** executes `verify_lab.py` in digest-pinned non-root `sinfallas/base-python-uv:3.15@sha256:...` with `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true --read-only` and `QA_MAX_CONCURRENT_CONTAINERS=1`, mounting the repository `:ro` into `/workspace` and copying fixtures into `/tmp` with Zero-Footprint verification. Covers domain validators (`attestation.py`, `sarif.py`, `fleet_lock.py`, `governance.py`), `hub-ingest.sh --dry-run`, and `publicar-docker-hub.sh --dry-run`.
- **`make qa-lab-live` (separated opt-in profile):** boots isolated Compose (`internal: true`, `QA_OFFLINE=1`) to run live PG17 `FORCE RLS` (`NOBYPASSRLS`) on all 10 tables, WORM immutability, KeyDB atomic idempotency/rate-limiting (`429`), owner token revocation (`401`), `/metrics` isolation, and HTTP ingestion tests.

### Trimodal Fixtures

- **Virgin:** empty tenant with `0` registered repositories, empty WORM ledger, and clean executive summary (`merge_ready_pct: 0.0`).
- **Nominal:** registered repository with signed `pr_verdict_attestation.json` (`schema_version: 1`, `manifest_sha256: null`), clean SARIF v2.1.0 with `partialFingerprints`, real `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`), `.qa-11x.json` (`schemaVersion: 3`), `bundle-manifest.json` (`schema_version: 1`), and `ci_gate_result.json` (`schema_version: "1.0.0"`).
- **Degraded:** SARIF containing `snippet` and synthetic `Bearer` secret (`SEC-06`), tampered HMAC signature (`422` + WORM rejection entry), drifted/uncertified `fleet.lock.json`, and SARIF suppression marked `status: "rejected"`.

### Adversarial Mutants & Regressions

- **Domain Mutants:** cross-tenant PG17 RLS read/revoke attempt (`NOBYPASSRLS`), `UPDATE`/`DELETE` on `audit_log_worm`, conflicting `Idempotency-Key` payload (`409`), `ingestor`/`auditor` privilege escalation (`403`), token passed in `argv`, and duplicate JSON keys (`*.badjson`).
- **Permanent Cross-Repo Regressions:** **R1** (`manifest_sha256: null` accepted in consumer repos), **R2** (native `qa-11x-fleet-sync` `fleet.lock.json` v1.0 ingested without HTTP 422), and **R6** (SARIF `status: "rejected"` counted as active finding, safe `float()`, pre-POST `--strip-snippets` + server-side `SEC-06` block).

---

## 🔗 Integration Contracts & Non-Regression

### Consumed Contracts

- **`pr_verdict_attestation.json`** (Owner: `qa-testing-blueprints`, `schema_version: 1`): canonical JSON + `attestation_sha256` + optional `hmac_sha256`; `manifest_sha256: str | null` (R1).
- **`*.sarif`** (Owner: `qa-testing-blueprints`, SARIF `2.1.0`): unified 4-level severity profile (`CRITICAL|HIGH|MEDIUM|LOW`), ignore `status: "rejected"`, `partialFingerprints`, zero source snippets (`SEC-06`) (R6).
- **`.qa-11x.json`** (Owner: `qa-testing-blueprints`, `schemaVersion: 3`): repository tier, stacks, and QA-11X version metadata.
- **`dist/fleet.lock.json`** (Owner: `qa-11x-fleet-sync`, `schema_version: "1.0"`): `manifest_sha256`, `certified_at`, `images[]` with `certified` boolean (R2).
- **`ci_gate_result.json`** (Owner: `qa-11x-ci-adapters`, `schema_version: "1.0.0"`): escaped JSON CI gate summary.
- **`bundle-manifest.json`** (Owner: `qa-11x-compliance-bundle`, `schema_version: 1`): metadata-only compliance verdict and digest summary.

### Produced Contracts

- **HTTP REST API (`/api/v1/*`):** `/health`, `/api/v1/repositories` (`GET`/`POST`, `/{id}`, `/{id}/hmac-key`), `/api/v1/ingest/{attestation,sarif,fleet-lock,metadata,compliance-manifest,ci-gate}`, `/api/v1/dashboard/summary`, `/api/v1/exports/compliance?format=json|csv`, `/api/v1/audit-log` (+ `/verify-chain`, `/checkpoint` in `v1.0.0`), and `/api/v1/tokens/{token_id}/revoke`.
- **Rule Zero CLI (`scripts/hub-ingest.sh` & `scripts/publicar-docker-hub.sh`):** executable (`100755`, `QA-GIT-MODE-01`) wrappers for deterministic offline-capable ingestion and strictly local multi-arch Docker Hub publication (`QA-GIT-GATE-01`).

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
