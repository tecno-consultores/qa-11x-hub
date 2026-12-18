<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-hub`

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![FastAPI + PG17 RLS](https://img.shields.io/badge/Backend-FastAPI_%2B_PG17_RLS-22d3ee.svg)](backend/)
[![Vue 3 + TypeScript](https://img.shields.io/badge/Frontend-Vue_3_%2B_TS-46b074.svg)](frontend/)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero--local-sovereignty)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md) · 📚 **[Full Documentation (`docs-11x`)](https://docs-11x.tecnoconsultores.net/qa-11x/repos/qa-11x-hub/)**

**Self-hosted multi-repository DevSecOps governance and cryptographic attestation portal for the [QA-11X](https://github.com/tecno-consultores/qa-11x) ecosystem.**

`qa-11x-hub` consolidates quality, security, and compliance posture across multiple organizations and repositories **without ever uploading source code**. It ingests and cryptographically verifies signed artifacts produced by the QA-11X suite (`pr_verdict_attestation.json`, SARIF v2.1.0, `.qa-11x.json` v3 metadata, `qa-11x-fleet-sync` `dist/fleet.lock.json` v1.0, `qa-11x-compliance-bundle` `bundle-manifest.json` v1, and `qa-11x-ci-adapters` `ci_gate_result.json` v1.0.0) inside a hardened, multi-tenant PostgreSQL 17 RLS + FastAPI + KeyDB + Vue 3 stack.

---

## Key Capabilities

- **Zero Source-Code Upload (`SEC-06`):** Only structured metadata, SARIF summaries, coverage metrics, and signed manifests cross the wire — never application source files, code snippets (`snippet`/`contextRegion`/`contents`/`rendered`), or repository secrets. Strict duplicate JSON key rejection is enforced at both API and CLI boundaries.
- **Cryptographic Attestation & Compliance Verification (`R1`):** Validates canonical `attestation_sha256` and per-repository Vault-encrypted `hmac_sha256` signatures (`hmac.compare_digest`), accepting `manifest_sha256: string | null` for consumer repositories without root `manifest.json`, and verifies canonical `manifest_sha256`/optional `hmac_sha256` on metadata-only `bundle-manifest.json` (`schema_version: 1`).
- **Unified SARIF v2.1.0 Deduplication & Suppression Aging (`R6`):** Enforces the ecosystem 4-level severity precedence (`CRITICAL|HIGH|MEDIUM|LOW`, ignoring `status: "rejected"` suppressions), deduplicates findings across scans via `partialFingerprints.primaryLocationLineHash`, and tracks `qa-11x-ignore` suppression aging without storing source code.
- **Canonical Fleet Drift & CI Gate Tracking (`R2`):** Ingests canonical `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`, keeping legacy `fleet_version`/`status` deprecated for 1 minor release) alongside `.qa-11x.json` v3 metadata (`POST /api/v1/ingest/metadata`) and `ci_gate_result.json` (`POST /api/v1/ingest/ci-gate`).
- **Strict Multi-Tenant Isolation & Runtime Hardening:** PostgreSQL 17 `FORCE ROW LEVEL SECURITY` on all 10 tables (`app_runtime_user` with `NOSUPERUSER NOBYPASSRLS`, SQLAlchemy `after_begin` tenant pinning, `security_invoker = true` views, WORM SHA-256 hash-chained `audit_log_worm`), KeyDB rate limiting on `401` auth failures and `/api/v1/ingest/*`, owner-scoped API token revocation (`POST /api/v1/tokens/{token_id}/revoke` + admin CLI), owner-only `/metrics` isolation (denied at Nginx), fail-closed `APP_ENV=production` secret validation, and full-tenant KPI/CSV/JSON exports without 100-repo truncation.
- **Idempotent Local Ingestion CLI (`scripts/hub-ingest.sh`):** Executable (`100755`) Rule Zero Docker wrapper with `--strip-snippets`, duplicate-key rejection, optional `--ca-bundle` TLS verification, and deterministic `Idempotency-Key` headers.

---

## Rule Zero & Local Sovereignty

- **100% Local / Self-Hosted Control (`QA-GIT-GATE-01`):** No SaaS dependency, no automated deploy/publish GitHub Actions, and no automated `git push`. Multi-arch Docker Hub publication (`sinfallas/qa-11x-hub-api` and `sinfallas/qa-11x-hub-web` for `linux/amd64,linux/arm64`) runs strictly from a local operator workstation via `make publish-docker-dry` / `make publish-docker`, paired with digest-pinned `docker-compose.prod.yml` (`@sha256:`).
- **Zero Host Pollution (`Rule Zero`):** All linting, type-checking, migrations, unit/integration/BDD/E2E tests, embedded labs, and local runtime run inside digest-pinned non-root ephemeral Docker containers serialized at `QA_MAX_CONCURRENT_CONTAINERS=1`.

---

## Architecture & Quality Gate (Standard QA-11X Enterprise)

- **FINOS CALM Architecture Model:** [`architecture/qa-11x-hub.calm.json`](architecture/qa-11x-hub.calm.json)
- **Active EARS Feature Specification:** [`docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md`](docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md)

```bash
# Local evaluation stack (100% Docker, 127.0.0.1 bound)
cp .env.example .env && chmod 600 .env
make up

# Ingest signed artifacts via Rule Zero CLI (supports --strip-snippets & --ca-bundle)
./scripts/hub-ingest.sh \
  --hub-url http://127.0.0.1:8080 \
  --repo-slug tecno-consultores/qa-11x \
  --attestation ../qa-testing-blueprints/.agents/artifacts/pr_verdict_attestation.json \
  --sarif ../qa-testing-blueprints/.agents/artifacts/qa-11x-audit.sarif \
  --strip-snippets

# Full serialized verification, embedded offline lab & live RLS/WORM/KeyDB lab
make qa-all             # lint, unit (>=95%), integration, Karate BDD, Playwright+Axe WCAG 2.1 AA
make qa-lab             # embedded offline laboratory (<60s, --network none, Zero-Footprint)
make qa-lab-live        # isolated internal:true Compose lab (QA_OFFLINE=1, PG17 RLS/WORM/KeyDB)
make publish-docker-dry # local multi-arch Docker Hub dry-run validation (zero push)
make down && make clean
```

---

## Official 10-Repository QA-11X Ecosystem

| Role | Repository | Purpose | Distribution Channel(s) |
| :--- | :--- | :--- | :--- |
| **Control Plane** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Global wave order (`ROADMAP`), shared contracts (`CONTRACTS`), suite changelog, and cross-repo EARS specs | Git (`DOCS_ONLY` governance) |
| **Core Engine** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) *(local: `qa-testing-blueprints`)* | Standard QA-11X blueprints (`15` stacks), `13` modular skills, `20` canonical MCP tools, `14` CLI commands | `npmjs` (`@sinfallas/mcp-qa-11x`) + MCP Registry |
| **Public Portal** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Official unified end-user portal for the entire QA-11X suite (bilingual SSG, `/ecosystem/`, `/benchmarks/`, `llms.txt`) | Cloudflare Pages (`https://qa-11x.tecnoconsultores.net/`) |
| **Ground-Truth Lab** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Multi-stack polyrepo testbed, opt-in A/B runner (`benchmarks/agentic/`), and chained 9-repo E2E (`E2E-01`/`E2E-02`) | Local Git clone + Rule Zero Docker |
| **Fleet Ops** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Local OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator (`33` images) | Standalone Git clone + `.deb` (`Architecture: all`, `v0.3.0`) |
| **CI Adapters** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Verification-only CI templates for GitLab CI Components, Azure DevOps, Bitbucket, and Forgejo/Gitea | Git ref/SHA-40 (direct GitHub + GitLab mirror) |
| **Compliance** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Deterministic zero-source NIST OSCAL 1.1.3, traceability matrix, and in-toto/SLSA Release Evidence Bundler | Standalone Git clone + `.deb` (`Architecture: all`, `v0.3.0`) |
| **Governance Hub** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Self-hosted multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 governance portal (zero source upload) | Docker Compose + Docker Hub (`sinfallas/qa-11x-hub-{api,web}`) |
| **Visual Studio** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | Strictly read-only `SEP-1865` single-file MCP App (`< 2 MiB`, `1` model tool) for Antigravity, VS Code & MCP hosts | `npmjs` (`@sinfallas/qa-11x-ui`) + MCP Registry |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | `$0` offline statistical validator (`pass^k`, bootstrap CI), versioned registry, and `dist/leaderboard.json` builder | Local Git clone + feeds `qa-11x-website` |

---

## Contributing & Community

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`TESTING.md`](TESTING.md), [`ROADMAP.md`](ROADMAP.md), and [`CHANGELOG.md`](CHANGELOG.md) before proposing changes or running local validations.
- All participants must abide by our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

---

## License

MIT License — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). See [`LICENSE`](LICENSE) for details.
