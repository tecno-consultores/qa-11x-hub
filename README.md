<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-hub`

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![FastAPI + PG17 RLS](https://img.shields.io/badge/Backend-FastAPI_%2B_PG17_RLS-22d3ee.svg)](backend/)
[![Vue 3 + TypeScript](https://img.shields.io/badge/Frontend-Vue_3_%2B_TS-46b074.svg)](frontend/)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero--local-sovereignty)

**Self-hosted multi-repository DevSecOps governance and cryptographic attestation portal for the [QA-11X](https://github.com/tecno-consultores/qa-11x) ecosystem.**

`qa-11x-hub` consolidates quality, security, and compliance posture across multiple organizations and repositories **without ever uploading source code**. It ingests and cryptographically verifies signed artifacts already produced by QA-11X (`pr_verdict_attestation.json`, SARIF v2.1.0, `.qa-11x.json` metadata, and `qa-11x-fleet-sync` lockfiles) inside a hardened, multi-tenant PostgreSQL 17 RLS + FastAPI + Vue 3 stack.

---

## Key Capabilities

- **Zero Source-Code Upload:** Only structured metadata, SARIF summaries, coverage metrics, and signed attestation manifests cross the wire — never application source files or repository secrets.
- **Cryptographic Attestation Verification:** Validates canonical `attestation_sha256` and per-repository `hmac_sha256` signatures (`hmac.compare_digest`) produced by `generate_pr_verdict.py` (`QA11X_ATTESTATION_KEY`), flagging tampered, unsigned, or diverged verdicts.
- **Strict Multi-Tenant Isolation (PG17 RLS + WORM):** Every tenant/client organization is isolated at the database engine layer (`FORCE ROW LEVEL SECURITY`, non-superuser `app_runtime_user` with `NOBYPASSRLS`, SQLAlchemy `after_begin` session pinning via `set_config`, `security_invoker = true` views, and append-only SHA-256 hash-chained `audit_log_worm`).
- **Multi-Repo Posture Dashboard (Vue 3):**
  - Compliance by organization, repository, and active tier (`starter` / `standard` / `enterprise`).
  - Version drift vs. latest `@sinfallas/mcp-qa-11x` and Docker fleet digest status (`fleet.lock.json`).
  - SARIF v2.1.0 severity trends (`CRITICAL` / `HIGH` / `MEDIUM`) and `qa-11x-ignore` suppression debt tracking.
  - Exportable executive audit snapshots (`JSON` / `CSV`) for ISO 27001, SOC 2, and DISA STIG reviews.
- **Idempotent Local Ingestion CLI (`scripts/hub-ingest.sh`):** Pushes local or test-runner artifacts using `Idempotency-Key` headers with safe retries and zero deployment lock-in.

---

## Rule Zero & Local Sovereignty

- **100% Local / Self-Hosted Control (`QA-GIT-GATE-01`):** No SaaS dependency, no remote deployment GitHub Actions, and no automated `git push`. GitHub Actions (when used) runs test suites exclusively.
- **Zero Host Pollution (`Rule Zero`):** All linting, type-checking, migrations, unit/integration/BDD/E2E tests, and local runtime run inside pinned, non-root ephemeral Docker containers (`sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, `postgres:17-alpine`, `eqalpha/keydb`, `sinfallas/karatelabs:2.1.4`, `mcr.microsoft.com/playwright:v1.65.2-noble`).

---

## Architecture Overview

```text
[Local Repo / Test Runner]
   ├── .agents/artifacts/pr_verdict_attestation.json  (SHA-256 + HMAC)
   ├── .agents/artifacts/qa-11x-audit.sarif           (SARIF v2.1.0)
   ├── .qa-11x.json                                   (Tier & metadata)
   └── fleet.lock.json                                (from qa-11x-fleet-sync)
            │
            │  POST /api/v1/ingest/*  (Bearer API Token + Idempotency-Key)
            ▼
┌──────────────────────────────────────────────────────────────────────┐
│  qa-11x-hub (Self-Hosted Docker Compose)                             │
│  ├── frontend/  Vue 3 + TS (Nginx unprivileged, OWASP OSHP headers)  │
│  ├── backend/   FastAPI + SQLAlchemy 2 + Alembic + AES-256-GCM Vault │
│  ├── postgres   PostgreSQL 17 (FORCE RLS, NOBYPASSRLS, WORM ledger)  │
│  └── keydb      KeyDB (atomic idempotency cache & rate limiting)     │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start (100% Docker)

```bash
# 1. Prepare local environment secrets (never committed, chmod 0600)
cp .env.example .env && chmod 600 .env

# 2. Run migrations and start the local stack
make up

# 3. Ingest a signed attestation from any local QA-11X repository
./scripts/hub-ingest.sh \
  --hub-url http://127.0.0.1:8080 \
  --repo-slug tecno-consultores/qa-11x \
  --attestation ../qa-testing-blueprints/.agents/artifacts/pr_verdict_attestation.json \
  --sarif ../qa-testing-blueprints/.agents/artifacts/qa-11x-audit.sarif

# 4. Stop and clean ephemeral containers
make down
```

---

## Quality Gate (Standard QA-11X)

```bash
make qa-lint        # ruff (CC<=5), mypy --strict, ESLint (--max-warnings 0), vue-tsc, ShellCheck/shfmt
make qa-unit        # Pytest (>=95% cov) + Vitest (>=95% cov) + BATS/kcov
make qa-integration # Alembic + real PG17 RLS/WORM negative isolation tests (Anti-Mock Blindness)
make qa-bdd         # Karate Labs HTTP/OSHP & Idempotency-Key black-box contracts
make qa-e2e         # Playwright + @axe-core WCAG 2.1 AA (dark & light parity)
make qa-all         # Full serialized Rule Zero certification suite
```

---

## Ecosystem

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Standard QA-11X blueprints, modular skills, and `@sinfallas/mcp-qa-11x`.
- **[`sinfallas/qa-11x-fleet-sync`](https://github.com/sinfallas/qa-11x-fleet-sync)** — Local OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator.
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Multi-stack polyrepo Ground-Truth Testbed.
- **[`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)** — Official documentation portal (`https://qa-11x.tecnoconsultores.net/`).

---

## Contributing & Community

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before proposing changes or running local validations.
- All participants must abide by our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

---

## License

MIT License — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). See [`LICENSE`](LICENSE) for details.
