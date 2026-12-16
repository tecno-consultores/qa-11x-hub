<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `qa-11x-hub` `v1.2.0` — Time-Series Trend Analytics, Consumer-First Mutation Ingestion & Pure-Python Server-Side Cosign Verification

- **Spec-ID:** SPEC-HUB-V120-TRENDS-COSIGN
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `qa-11x-hub/backend/migrations/versions/`, `qa-11x-hub/backend/src/qa_hub/`, `qa-11x-hub/backend/tests/`, `qa-11x-hub/frontend/src/`, `qa-11x-hub/docs/schemas/openapi-v1.json`, `qa-11x-ci-adapters/schemas/ci-gate-result.v1.schema.json`, `qa-11x-ci-adapters/core/qa-11x-ci-runner.sh`, `qa-11x-ci-adapters/tests/`, `qa-11x-hub/ROADMAP.{md,es.md}`, `qa-11x-hub/CHANGELOG.{md,es.md}`, `qa-11x-hub/TESTING.{md,es.md}`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 20 (`5.4`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-005** of `qa-11x-ecosystem/docs/specs/ecosystem/wave5-v120-sast-signing-and-trends.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN **Consumer-First (`I1`)** mutation ingestion is added across `qa-11x-hub` and `qa-11x-ci-adapters`, THE SYSTEM SHALL FIRST update `qa-11x-hub/backend/src/qa_hub/domain/governance.py` (`CiGateResultSchema`) with strictly optional additive fields `mutation_msi_pct: float | None = Field(default=None, ge=0.0, le=100.0)` and `mutation_mode: Literal["full", "incremental"] | None = None` (keeping `extra="forbid"`, `schema_version: Literal["1.0.0"]`, and `100%` backward compatibility when omitted), SECOND update `qa-11x-ci-adapters/schemas/ci-gate-result.v1.schema.json` with matching optional properties, and THIRD update `qa-11x-ci-adapters/core/qa-11x-ci-runner.sh` to read optional `.agents/.cache/mutation_summary.json` (`I8`, `schema_version: "1.0"`) and emit `mutation_msi_pct` + `mutation_mode` ONLY when present and valid; IF `mutation_msi_pct` is outside `[0, 100]` or `mutation_mode` is invalid THEN Hub ingestion SHALL fail closed with `HTTP 422`.
- **REQ-002** `[MUST]` (`Ubiquitous` + `Unwanted`): WHEN `qa-11x-hub` adds Alembic migration `0003` (`backend/migrations/versions/20261216_0003_v120_trends_and_cosign.py`), THE SYSTEM SHALL add strictly additive nullable columns / tenant-scoped tables under PostgreSQL 17 `ENABLE` + `FORCE ROW LEVEL SECURITY` (`NOSUPERUSER NOBYPASSRLS`, `current_setting('app.current_tenant_id', true)::uuid`) for: (a) `mutation_msi_pct` (`NUMERIC(5,2)`) & `mutation_mode` (`VARCHAR(16)`) on CI gate/evidence runs, (b) `cosign_public_key_pem` (`TEXT`, public PEM ONLY — never private keys!) on `repositories`, and (c) `cosign_status` (`VARCHAR(32)`: `VERIFIED_COSIGN` | `UNSIGNED` | `INVALID_COSIGN`) & `cosign_bundle_sha256` (`CHAR(64)`) on ingested attestations/manifests/fleet snapshots, AND the migration SHALL pass Step 17 `verify_pg_migration_safety.py` (`Squawk` PG17 Gate 7) with `0` active `HIGH` lock hazards; IF any table lacks `FORCE ROW LEVEL SECURITY` or fails `Squawk` Gate 7 THEN certification SHALL fail closed (`rc != 0`).
- **REQ-003** `[MUST]` (`Event-driven` + `Unwanted`): WHEN a client submits a detached `.cosign.bundle` sidecar (via optional `X-QA11X-Cosign-Bundle` base64 header or dedicated ingestion envelope field — NEVER mutating `pr_verdict_attestation.json` or `fleet.lock.json` roots per `I1`) to `POST /api/v1/ingest/{attestation,compliance-bundle,fleet-lock}`, THE SYSTEM SHALL verify the asymmetric signature **server-side in pure Python (`cryptography` ECDSA/Ed25519)** against the tenant repository's registered `cosign_public_key_pem` with `0` subprocess invocations and `0` external network/SaaS calls, recording `VERIFIED_COSIGN` in DB and WORM audit log on valid match; IF a `.cosign.bundle` is supplied and cryptographic verification fails (tampered payload, invalid signature, malformed bundle, or missing/mismatched repo public key) THEN Hub SHALL fail closed with `HTTP 422` (`INVALID_COSIGN`) and record the rejection in `audit_log_worm`; IF a private PEM header (`PRIVATE KEY`) is submitted to public-key registration THEN Hub SHALL reject it with `HTTP 422` (`SEC-06`).
- **REQ-004** `[MUST]` (`Event-driven` + `Unwanted`): WHEN an authenticated tenant queries read-only trend API endpoints (`GET /api/v1/trends/summary?window=30d|90d|180d[&repo_id=...]`, `GET /api/v1/trends/sarif-mttr?window=...`, `GET /api/v1/trends/coverage-msi?window=...`, `GET /api/v1/trends/fleet-drift?window=...`), THE SYSTEM SHALL enforce PostgreSQL 17 RLS tenant isolation (`app.current_tenant_id`) and return deterministic time-bucketed JSON series (`p95 <= 250ms` on nominal fixture) computing: (a) SARIF MTTR (mean/median resolution hours grouped by `partialFingerprints` across first-seen -> resolved transitions), (b) `line_coverage_pct`, `branch_coverage_pct`, and `mutation_msi_pct` (`mutation_mode`) history, (c) `fleet_drift_count` history, and (d) Cosign verification status counts (`VERIFIED_COSIGN` vs `HMAC`/`SHA256`), containing strictly `0` source-code lines (`SEC-06`); IF `window` is outside `{30d, 90d, 180d}` or cross-tenant `repo_id` is requested THEN Hub SHALL fail closed (`HTTP 422` / `HTTP 404` with zero cross-tenant leak).
- **REQ-005** `[MUST]` (`Ubiquitous` + `Unwanted`): WHEN the Vue 3 executive dashboard renders trend analytics and repository posture in `qa-11x-hub/frontend/src/`, THE SYSTEM SHALL render pure inline SVG charts (`<svg role="img" aria-label="...">` + accessible data table toggle/fallback, `0` external CDN scripts/styles, `0` Chart.js/ECharts bloat, `0` `v-html`/`innerHTML`) for SARIF MTTR, coverage + MSI curves, and `fleet_drift_count` across `30d`/`90d`/`180d` window toggles, plus a **Cosign Verified** cryptographic badge alongside HMAC status, achieving `0` WCAG 2.1 AA violations in both Dark and Light themes (`Playwright + Axe` at `1280x720`); IF any `v-html`, external CDN origin, or WCAG AA contrast violation is detected THEN ESLint/Playwright+Axe SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL regenerate frozen `docs/schemas/openapi-v1.json`, co-evolve `>= 95%` branch-coverage backend Pytest + frontend Vitest + Playwright/Axe + `tests/lab/` offline lab + `qa-11x-lab` `E2E-01`/`E2E-02` tests (`QA-TEST-SYNC-01`), pass `Squawk` Gate 7 on migration `0003`, update bilingual `README.{md,es.md}`, `ROADMAP.{md,es.md}`, `CHANGELOG.{md,es.md}`, `TESTING.{md,es.md}`, and mirror EN/ES documentation on `qa-11x-website` (preserving `62` SSG routes and `7` header links per `ADR-001`), stopping at certified local `git commit` (`QA-GIT-GATE-01`); IF any test, RLS cross-tenant probe, or `E2E-01`/`E2E-02` check fails THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Spawning a `cosign` CLI subprocess or calling Rekor/Fulcio online services from inside the `qa-11x-hub` API container.
- Uploading source code, snippets, or private signing keys to `qa-11x-hub` (`SEC-06`).
- Adding third-party CDN charting libraries to `qa-11x-hub/frontend`.
- Mutating `pr_verdict_attestation.json` (`v1`) or `fleet.lock.json` (`"1.0"`) root schemas (`I1`).
- Automated `docker push` or `git push` (`QA-GIT-GATE-01`).

---

## 3. Contracts & Behavioral Invariants

- **Additive `ci_gate_result.json` (`schema_version: "1.0.0"`):** Optional properties `"mutation_msi_pct": { "type": ["number", "null"], "minimum": 0, "maximum": 100 }` and `"mutation_mode": { "type": ["string", "null"], "enum": ["full", "incremental", null] }` (omitted when `.agents/.cache/mutation_summary.json` is absent).
- **Pure-Python Cosign Verification:** Verifies Cosign v2 bundle (`messageSignature.signature` + `messageSignature.messageDigest` or DSSE payload signature) using `cryptography` against `repositories.cosign_public_key_pem`, failing closed on unknown key/algorithm or digest mismatch.
- **Zero-Source Guarantee (`SEC-06`):** All trend endpoints return strictly numeric aggregates, timestamps, rule IDs, and 64-hex digests (`0` source snippets).

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `backend/src/qa_hub/domain/governance.py:L90`, `backend/src/qa_hub/services/governance_ingest_service.py:L390` | `backend/tests/test_v120_trends_cosign.unit.py:L170`, `backend/tests/test_pg17_rls_worm.int.py:L610` | Consumer-First (`I1`) optional `mutation_msi_pct`/`mutation_mode` with `extra="forbid"` & `422` bounds |
| REQ-002 | MUST | PASS | `backend/migrations/versions/20261216_0003_v120_trends_and_cosign.py:L25`, `backend/src/qa_hub/db/governance_models.py:L190` | `backend/tests/test_pg17_rls_worm.int.py:L26`, `tests/lab/verify_lab_live.py:L30` | Alembic `0003` PG17 `FORCE RLS` (`11/11` tables), `alembic check` clean, `Squawk` Gate 7 `0` `HIGH` |
| REQ-003 | MUST | PASS | `backend/src/qa_hub/domain/cosign.py:L55`, `backend/src/qa_hub/services/ingest_service.py:L80`, `backend/src/qa_hub/api/repositories.py:L145` | `backend/tests/test_v120_trends_cosign.unit.py:L200`, `tests/bats/test_hub_ingest.bats:L151`, `tests/lab/verify_lab.py:L105` | Pure-Python `cryptography` ECDSA/Ed25519 + DSSE verification (`0` subprocesses) & `SEC-06` `PRIVATE KEY` `422` |
| REQ-004 | MUST | PASS | `backend/src/qa_hub/api/trends.py:L30`, `backend/src/qa_hub/services/trends_service.py:L160`, `backend/src/qa_hub/schemas/trends.py:L18` | `backend/tests/test_v120_trends_cosign.unit.py:L620`, `backend/tests/test_pg17_rls_worm.int.py:L635` | `4` read-only RLS-isolated trend APIs (`30d\|90d\|180d`), cross-tenant `404`, invalid window `422`, `0` source |
| REQ-005 | MUST | PASS | `frontend/src/components/TrendSparkChart.vue:L1`, `frontend/src/components/TrendsPanel.vue:L1`, `frontend/src/utils/badges.ts:L32` | `frontend/src/components/TrendsPanel.unit.ts:L1`, `frontend/src/utils/badges.unit.ts:L35`, `frontend/e2e/hub.e2e.ts:L25` | Pure inline SVG zero-CDN charts + table fallback + Cosign Verified badge (`0` `v-html`, `0` WCAG AA violations) |
| REQ-006 | MUST | PASS | `docs/schemas/openapi-v1.json:L1`, `architecture/qa-11x-hub.calm.json:L5`, `CHANGELOG.md:L10` | `backend/tests/test_v100_contracts.unit.py:L236`, `tests/lab/verify_lab.py:L270` | Frozen OpenAPI v1.2.0, `98.20%` backend + `95.98%` frontend + `99.07%` bash kcov + Karate 5/5 + Playwright+Axe 2/2 |
