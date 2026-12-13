<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Testing & Quality Certification Guide (`qa-11x-hub`)

All verification in `qa-11x-hub` follows **QA-11X Tier `enterprise`** and **Rule Zero**: zero Python, Node, `pnpm`, linters, or test runners execute directly on the host. Every check runs inside digest-pinned, non-root ephemeral Docker containers serialized at `QA_MAX_CONCURRENT_CONTAINERS=1`.

## Quality Gates Summary

| Layer | Suite | Mandatory Threshold | Command |
| :--- | :--- | :--- | :--- |
| **Backend Static** | `ruff check` (`C901 <= 5`), `ruff format --check`, `mypy --strict`, `bandit` | 0 errors / `CC <= 5` | `make qa-lint-backend` |
| **Backend Unit** | `pytest` (hermetic unit + trimodal fixtures) | `>= 95.0%` lines & branches | `make qa-unit-backend` |
| **Backend DB & RLS** | Alembic ↔ ORM parity + live PG17 `app_runtime_user` (`NOBYPASSRLS`) RLS/WORM/HMAC/Idempotency tests | 100% pass (Anti-Mock Blindness) | `make qa-integration` |
| **Frontend Static** | `vue-tsc --noEmit`, Prettier, ESLint (`--max-warnings 0`, `complexity: 5`, `sonarjs <= 15`, `security`) | 0 warnings / 0 orphans / 0 `v-html` | `make qa-lint-frontend` |
| **Frontend Unit** | Vitest (`@vitest/coverage-v8`) | `>= 95.0%` lines, branches, functions, statements | `make qa-unit-frontend` |
| **Frontend E2E + A11y** | Playwright Screenplay + `@axe-core/playwright` (`1280x720`, dark & light themes) | 0 WCAG 2.1 AA violations | `make qa-e2e` |
| **HTTP BDD Contracts** | Karate Labs (`sinfallas/karatelabs:2.1.4`) against live Compose stack | 0 failures (OSHP, RBAC, Idempotency, WORM) | `make qa-bdd` |
| **Bash CLI QA** | `shellcheck -x`, `shfmt -i 2 -ci -d`, BATS + rootless `kcov`, `100755` mode | 0 warnings, `>= 95%` kcov | `make qa-lint-bash && make qa-unit-bash` |

## Running the Full Serialized Suite

```bash
make qa-lint        # Backend + Frontend + Bash static checks
make qa-unit        # Backend + Frontend + Bash unit suites (>= 95%)
make qa-integration # Alembic check + live PostgreSQL 17 RLS/WORM + KeyDB tests
make qa-bdd         # Karate Labs black-box HTTP contracts over live Compose stack
make qa-e2e         # Playwright Screenplay + Axe WCAG 2.1 AA over live Nginx + API stack
make qa-all         # Complete serialized pipeline
```

## Workspace Cleanup (Rule Zero Hygiene)

```bash
make clean          # Tears down ephemeral Compose containers and removes L1 caches (keeps reports & Docker images)
```
