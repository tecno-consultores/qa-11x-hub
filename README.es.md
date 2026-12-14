<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-hub`

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![FastAPI + PG17 RLS](https://img.shields.io/badge/Backend-FastAPI_%2B_PG17_RLS-22d3ee.svg)](backend/)
[![Vue 3 + TypeScript](https://img.shields.io/badge/Frontend-Vue_3_%2B_TS-46b074.svg)](frontend/)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero-y-soberanía-local)

**Portal auto-hospedado de gobernanza DevSecOps multi-repositorio y atestación criptográfica para el ecosistema [QA-11X](https://github.com/tecno-consultores/qa-11x).**

`qa-11x-hub` consolida la postura de calidad, seguridad y cumplimiento entre múltiples organizaciones y repositorios **sin subir jamás código fuente**. Ingiere y verifica criptográficamente los artefactos firmados ya generados por QA-11X (`pr_verdict_attestation.json`, SARIF v2.1.0, metadatos `.qa-11x.json` y lockfiles de `qa-11x-fleet-sync`) sobre una arquitectura endurecida multi-tenant con PostgreSQL 17 RLS + FastAPI + Vue 3.

---

## Capacidades Principales

- **Cero Subida de Código Fuente:** Solo viajan metadatos estructurados, resúmenes SARIF, métricas de cobertura y manifiestos de atestación firmados — nunca archivos de código de la aplicación ni secretos del repositorio.
- **Verificación Criptográfica de Atestaciones:** Valida firmas canónicas `attestation_sha256` y `hmac_sha256` por repositorio (`hmac.compare_digest`) emitidas por `generate_pr_verdict.py` (`QA11X_ATTESTATION_KEY`), marcando y rechazando veredictos manipulados, sin firma o divergentes.
- **Aislamiento Multi-Tenant Estricto (PG17 RLS + WORM):** Cada organización/cliente se aísla directamente en el motor de base de datos (`FORCE ROW LEVEL SECURITY`, rol sin privilegios `app_runtime_user` con `NOBYPASSRLS`, fijación por transacción mediante hook `after_begin` y `set_config`, vistas con `security_invoker = true` y bitácora inmutable `audit_log_worm` encadenada con SHA-256).
- **Tablero Multi-Repositorio (Vue 3):**
  - Cumplimiento por organización, repositorio y tier activo (`starter` / `standard` / `enterprise`).
  - Detección de deriva de versión frente al último `@sinfallas/mcp-qa-11x` y estado de digests de flota Docker (`fleet.lock.json`).
  - Tendencias de severidad SARIF v2.1.0 (`CRITICAL` / `HIGH` / `MEDIUM`) y deuda de supresiones `qa-11x-ignore`.
  - Paquetes ejecutivos exportables (`JSON` / `CSV` con neutralización anti-inyección de fórmulas) para auditorías ISO 27001, SOC 2 y DISA STIG.
- **CLI Local Idempotente de Ingesta (`scripts/hub-ingest.sh`):** Envía artefactos locales o de runners de prueba con cabecera `Idempotency-Key` determinista, reintentos seguros y cero dependencia SaaS.

---

## Rule Zero y Soberanía Local

- **Control 100% Local / Auto-Hospedado (`QA-GIT-GATE-01`):** Sin dependencia SaaS, sin GitHub Actions de despliegue remoto ni `git push` automatizado. GitHub Actions (cuando se habilita) ejecuta exclusivamente pruebas y linters.
- **Cero Contaminación del Host (`Rule Zero`):** Todo el linting, type-checking, migraciones, pruebas unitarias/integración/BDD/E2E y ejecución local corren dentro de contenedores Docker efímeros no-root fijados por `@sha256:` (`sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, `postgres:17-alpine`, `eqalpha/keydb`, `sinfallas/karatelabs:2.1.4`, `mcr.microsoft.com/playwright:v1.65.2-noble`).

---

## Arquitectura General

```text
[Repositorio Local / Runner de Pruebas]
   ├── .agents/artifacts/pr_verdict_attestation.json  (SHA-256 + HMAC)
   ├── .agents/artifacts/qa-11x-audit.sarif           (SARIF v2.1.0)
   ├── .qa-11x.json                                   (Tier y metadatos)
   └── fleet.lock.json                                (desde qa-11x-fleet-sync)
            │
            │  POST /api/v1/ingest/*  (Bearer API Token + Idempotency-Key)
            ▼
┌──────────────────────────────────────────────────────────────────────┐
│  qa-11x-hub (Docker Compose Auto-Hospedado)                          │
│  ├── frontend/  Vue 3 + TS (Nginx unprivileged, cabeceras OSHP)      │
│  ├── backend/   FastAPI + SQLAlchemy 2 + Alembic + Vault AES-256-GCM │
│  ├── postgres   PostgreSQL 17 (FORCE RLS, NOBYPASSRLS, ledger WORM)  │
│  └── keydb      KeyDB (caché atómica de idempotencia y rate limit)   │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Inicio Rápido (100% Docker)

```bash
# 1. Preparar secretos locales (nunca versionados, chmod 0600)
cp .env.example .env && chmod 600 .env

# 2. Ejecutar migraciones e iniciar el stack local
make up

# 3. Ingerir una atestación firmada desde cualquier repositorio QA-11X local
./scripts/hub-ingest.sh \
  --hub-url http://127.0.0.1:8080 \
  --repo-slug tecno-consultores/qa-11x \
  --attestation ../qa-testing-blueprints/.agents/artifacts/pr_verdict_attestation.json \
  --sarif ../qa-testing-blueprints/.agents/artifacts/qa-11x-audit.sarif

# 4. Detener y limpiar contenedores efímeros
make down
```

---

## Compuerta de Calidad (Estándar QA-11X)

```bash
make qa-lint        # ruff (CC<=5), mypy --strict, ESLint (--max-warnings 0), vue-tsc, ShellCheck/shfmt
make qa-unit        # Pytest (>=95% cob) + Vitest (>=95% cob) + BATS/kcov
make qa-integration # Alembic + pruebas negativas reales PG17 RLS/WORM (Anti-Mock Blindness)
make qa-bdd         # Contratos caja negra Karate Labs HTTP/OSHP e Idempotency-Key
make qa-e2e         # Playwright + @axe-core WCAG 2.1 AA (paridad oscuro y claro)
make qa-all         # Suite completa serializada Rule Zero
```

---

## Ecosistema

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Blueprints QA-11X, skills modulares y `@sinfallas/mcp-qa-11x`.
- **[`sinfallas/qa-11x-fleet-sync`](https://github.com/sinfallas/qa-11x-fleet-sync)** — Verificador local de digests OCI, certificador de contratos runtime y rotador atómico `@sha256:`.
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Banco de pruebas multi-stack Ground-Truth.
- **[`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)** — Portal oficial de documentación (`https://qa-11x.tecnoconsultores.net/`).

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Consulta [`LICENSE`](LICENSE) para más detalles.
