<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contributing to `qa-11x-hub`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CONTRIBUTING.es.md)

Thank you for contributing to **`qa-11x-hub`** (`tecno-consultores/qa-11x-hub`), the self-hosted multi-repository DevSecOps governance and cryptographic attestation portal for the QA-11X ecosystem.

---

## 1. Repository Invariants & AI Agent Directives

- **Zero Source-Code Upload & Multi-Tenant Hardening:** Never ingest or store source snippets (`SEC-06`). Preserve PostgreSQL 17 RLS (`NOSUPERUSER NOBYPASSRLS`, `FORCE ROW LEVEL SECURITY`, `after_begin` tenant pinning, `WITH (security_invoker = true)` views), append-only WORM hash-chained audit logs, AES-256-GCM vault encryption, Service RBAC, and atomic KeyDB + PG17 `Idempotency-Key` enforcement.
- **Frontend Parity & Hygiene:** Keep Vue 3 + TypeScript strictly WCAG 2.1 AA in Dark & Light modes, zero external fonts, zero `v-html`, and zero orphan `.vue` components.
- **AI Coding Agents:** Autonomous agents must follow [AGENTS.md](AGENTS.md) and coordinate shared ingestion contracts (`pr_verdict_attestation.json`, SARIF v2.1.0, `fleet.lock.json`) with `tecno-consultores/qa-11x-ecosystem`.

## 2. How to Propose Changes

1. **Spec Before Code (SDD / EARS):** Non-trivial features require an approved EARS specification (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) before implementation; cross-repo changes coordinate with `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-Evolve Tests (`QA-TEST-SYNC-01`):** Update backend pytest (`>= 95%` coverage + real PG17/KeyDB integration), frontend Vitest + Playwright/Axe E2E, Karate BDD scenarios, and BATS suites alongside every code or schema change.
3. **Bilingual Documentation Parity:** Keep [README.md](README.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [TESTING.md](TESTING.md) synchronized with their 1:1 Spanish mirrors (`*.es.md`), with zero broken links and zero hardcoded host paths (`SEC-06`).
4. **Local Sovereignty (`QA-GIT-GATE-01`):** Use Conventional Commits in English (`feat(backend): ...`, `fix(rls): ...`, `docs(hub): ...`). CI must remain strictly verification-only; never add auto-deploy or auto-push workflows.

## 3. Mandatory Offline Validation (Rule Zero)

Run all linters, migrations, unit/integration, BDD, and E2E suites inside non-root ephemeral Docker (`--rm --restart=no --cap-drop=ALL`, serialized `QA_MAX_CONCURRENT_CONTAINERS=1`), as documented in [TESTING.md](TESTING.md):

```bash
make qa-ci
make qa-all
make clean
```

## 4. Code of Conduct & Security

- All participants must abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues privately following [SECURITY.md](SECURITY.md) rather than opening public issues.
