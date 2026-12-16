<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Guía de Pruebas y Certificación de Calidad (`qa-11x-hub`)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](TESTING.md) · **Español (Espejo 1:1)**

Toda verificación en `qa-11x-hub` sigue **QA-11X Tier `enterprise`** y **Rule Zero**: cero ejecuciones de Python, Node, `pnpm`, linters o pruebas en el host. Cada validación corre dentro de contenedores Docker efímeros no-root fijados por `@sha256:` y serializados a `QA_MAX_CONCURRENT_CONTAINERS=1`.

## Resumen de Compuertas de Calidad

| Capa | Suite | Umbral Obligatorio | Comando |
| :--- | :--- | :--- | :--- |
| **Backend Estático** | `ruff check` (`C901 <= 5`), `ruff format --check`, `mypy --strict`, `radon` Grado A, `bandit` | 0 errores / `CC <= 5` / `MI >= A` | `make qa-lint-backend` |
| **Backend Unitario** | `pytest` (pruebas herméticas + fixtures trimodales + `REQ-001`..`REQ-009`) | `>= 95.0%` líneas y ramas | `make qa-unit-backend` |
| **Backend BD y RLS** | Paridad Alembic ↔ ORM + `Squawk` PG17 Gate 7 (`0` `HIGH`) + PG17 real `app_runtime_user` (`NOBYPASSRLS`) 11 tablas RLS/WORM/Cosign/Tendencias | 100% pass (Anti-Mock Blindness) | `make qa-integration` |
| **Frontend Estático** | `vue-tsc --noEmit`, Prettier, ESLint (`--max-warnings 0`, `complexity: 5`, `sonarjs <= 15`, `security`) | 0 advertencias / 0 huérfanos / 0 `v-html` | `make qa-lint-frontend` |
| **Frontend Unitario** | Vitest (`@vitest/coverage-v8`) | `>= 95.0%` líneas, ramas, funciones y sentencias | `make qa-unit-frontend` |
| **Frontend E2E + A11y** | Playwright Screenplay + `@axe-core/playwright` (`1280x720`, temas oscuro y claro, `shm_size: 1gb`, `/metrics` 404) | 0 violaciones WCAG 2.1 AA | `make qa-e2e` |
| **Contratos BDD HTTP** | Karate Labs (`sinfallas/karatelabs:2.1.4`) sobre stack Compose real | 0 fallos (OSHP, RBAC, Idempotencia `201`/`200`/`409`, R1/R2/R6, WORM) | `make qa-bdd` |
| **QA Bash CLI** | `shellcheck -x`, `shfmt -i 2 -ci -d`, BATS + `kcov` rootless, modo `100755` (`hub-ingest.sh` + `publicar-docker-hub.sh`) | 0 advertencias, `>= 95%` kcov | `make qa-lint-bash && make qa-unit-bash` |
| **Lab Embebido Offline** | `tests/lab/verify_lab.py` (trimodal + mutantes, R1/R2/R6, CLI `--dry-run`, `--network none`, `:ro`) | `< 60s`, Zero-Footprint | `make qa-lab` |
| **Lab Vivo Aislado** | `tests/lab/verify_lab_live.py` (`QA_OFFLINE=1`, Compose `internal: true`, PG17 RLS/WORM, KeyDB 429, revocación) | 100% pass, desmontaje automático | `make qa-lab-live` |
| **Dry-Run Docker Hub** | `scripts/publicar-docker-hub.sh --dry-run` (multi-arch `amd64+arm64`, pines `@sha256:` en `docker-compose.prod.yml`) | 0 pushes (`QA-GIT-GATE-01`) | `make publish-docker-dry` |

## Ejecución Completa Serializada

```bash
make qa-lint            # Análisis estático Backend + Frontend + Bash
make qa-unit            # Suites unitarias Backend + Frontend + Bash (>= 95%)
make qa-integration     # Alembic check + pruebas reales PostgreSQL 17 RLS/WORM + KeyDB
make qa-bdd             # Contratos HTTP caja negra Karate Labs sobre stack Compose real
make qa-e2e             # Playwright Screenplay + Axe WCAG 2.1 AA sobre Nginx + API reales
make qa-all             # Pipeline completo serializado
make qa-lab             # Laboratorio embebido offline (<60s, --network none, Zero-Footprint)
make qa-lab-live        # Lab Compose aislado internal:true (QA_OFFLINE=1)
make publish-docker-dry # Validación dry-run local multi-arch Docker Hub
```

## Limpieza del Workspace (Higiene Rule Zero)

```bash
make clean          # Baja contenedores efímeros y elimina cachés L1 (preserva reportes e imágenes Docker)
```
