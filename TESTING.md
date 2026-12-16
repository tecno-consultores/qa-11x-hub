<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Testing & Quality Certification Guide (`qa-11x-hub`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

All verification in `qa-11x-hub` follows **QA-11X Tier `enterprise`** and **Rule Zero**: zero Python, Node, `pnpm`, linters, or test runners execute directly on the host. Every check runs inside digest-pinned, non-root ephemeral Docker containers serialized at `QA_MAX_CONCURRENT_CONTAINERS=1`.

## Quality Gates Summary

| Layer | Suite | Mandatory Threshold | Command |
| :--- | :--- | :--- | :--- |
| **Backend Static** | `ruff check` (`C901 <= 5`), `ruff format --check`, `mypy --strict`, `radon` Grade A, `bandit` | 0 errors / `CC <= 5` / `MI >= A` | `make qa-lint-backend` |
| **Backend Unit** | `pytest` (hermetic unit + trimodal fixtures + `REQ-001`..`REQ-009`) | `>= 95.0%` lines & branches | `make qa-unit-backend` |
| **Backend DB & RLS** | Alembic ↔ ORM parity + `Squawk` PG17 Gate 7 (`0` `HIGH`) + live PG17 `app_runtime_user` (`NOBYPASSRLS`) 11-table RLS/WORM/Cosign/Trends tests | 100% pass (Anti-Mock Blindness) | `make qa-integration` |
| **Frontend Static** | `vue-tsc --noEmit`, Prettier, ESLint (`--max-warnings 0`, `complexity: 5`, `sonarjs <= 15`, `security`) | 0 warnings / 0 orphans / 0 `v-html` | `make qa-lint-frontend` |
| **Frontend Unit** | Vitest (`@vitest/coverage-v8`) | `>= 95.0%` lines, branches, functions, statements | `make qa-unit-frontend` |
| **Frontend E2E + A11y** | Playwright Screenplay + `@axe-core/playwright` (`1280x720`, dark & light themes, `shm_size: 1gb`, `/metrics` 404) | 0 WCAG 2.1 AA violations | `make qa-e2e` |
| **HTTP BDD Contracts** | Karate Labs (`sinfallas/karatelabs:2.1.4`) against live Compose stack | 0 failures (OSHP, RBAC, Idempotency `201`/`200`/`409`, R1/R2/R6, WORM) | `make qa-bdd` |
| **Bash CLI QA** | `shellcheck -x`, `shfmt -i 2 -ci -d`, BATS + rootless `kcov`, `100755` mode (`hub-ingest.sh` + `publicar-docker-hub.sh`) | 0 warnings, `>= 95%` kcov | `make qa-lint-bash && make qa-unit-bash` |
| **Embedded Offline Lab** | `tests/lab/verify_lab.py` (trimodal + mutants, R1/R2/R6, CLI `--dry-run`, `--network none`, `:ro`) | `< 60s`, Zero-Footprint | `make qa-lab` |
| **Isolated Live Lab** | `tests/lab/verify_lab_live.py` (`QA_OFFLINE=1`, Compose `internal: true`, PG17 RLS/WORM, KeyDB 429, token revoke) | 100% pass, automatic teardown | `make qa-lab-live` |
| **Docker Hub Dry-Run** | `scripts/publicar-docker-hub.sh --dry-run` (multi-arch `amd64+arm64`, `docker-compose.prod.yml` `@sha256:` checks) | 0 pushes (`QA-GIT-GATE-01`) | `make publish-docker-dry` |

## Running the Full Serialized Suite

```bash
make qa-lint            # Backend + Frontend + Bash static checks
make qa-unit            # Backend + Frontend + Bash unit suites (>= 95%)
make qa-integration     # Alembic check + live PostgreSQL 17 RLS/WORM + KeyDB tests
make qa-bdd             # Karate Labs black-box HTTP contracts over live Compose stack
make qa-e2e             # Playwright Screenplay + Axe WCAG 2.1 AA over live Nginx + API stack
make qa-all             # Complete serialized pipeline
make qa-lab             # Embedded offline laboratory (<60s, --network none, Zero-Footprint)
make qa-lab-live        # Isolated internal:true Compose lab (QA_OFFLINE=1)
make publish-docker-dry # Local multi-arch Docker Hub release dry-run validation
```

## Workspace Cleanup (Rule Zero Hygiene)

```bash
make clean          # Tears down ephemeral Compose containers and removes L1 caches (keeps reports & Docker images)
```
