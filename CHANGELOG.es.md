<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios

Todos los cambios relevantes de `qa-11x-hub` se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

### Agregado
- Documentos bilingües de gobernanza comunitaria ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) y [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).

## [0.1.0] - 2026-12-13

### Agregado
- **Backend Multi-Tenant FastAPI (`backend/`):**
  - Esquema PostgreSQL 17 (paridad Alembic + ORM SQLAlchemy 2 Async) con rol dedicado `app_runtime_user` (`NOSUPERUSER NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY` en todas las tablas multi-tenant (`tenants`, `api_tokens`, `repositories`, `attestations`, `sarif_reports`, `audit_log_worm`), fijación de tenant en el hook `after_begin` y vistas ejecutivas `WITH (security_invoker = true)`.
  - Bitácora WORM inmutable (`audit_log_worm`) protegida con triggers `BEFORE UPDATE OR DELETE`, `BIGINT seq_num`, `pg_advisory_xact_lock` y verificación de cadena SHA-256 `prev_hash` → `entry_hash` (`/api/v1/audit-log/verify-chain`).
  - Bóveda cifrada AES-256-GCM (`security/vault.py`) con `HUB_VAULT_KEY`, AAD por tenant, rotación de claves y borrado de memoria `bytearray`.
  - RBAC en capa de servicio (`owner` | `auditor` | `ingestor`), idempotencia atómica KeyDB + PG17 (`Idempotency-Key` `201`/`200` replay / `409 Conflict`), cabeceras OWASP OSHP y redacción de tokens en logs (`SEC-06`).
  - Paridad 1:1 en canonicalización y verificación SHA-256 / HMAC-SHA256 para `pr_verdict_attestation.json` (`VERIFIED_HMAC`, `VERIFIED_SHA256_ONLY`, `SIGNATURE_MISMATCH` → `422` + registro WORM, `INVALID_SCHEMA`), ingesta SARIF v2.1.0 sin código fuente, detección de drift con `fleet.lock.json`, KPIs de dashboard y exportación de cumplimiento JSON/CSV (neutralizando inyección de fórmulas CSV).
- **Frontend Ejecutivo (`frontend/`):**
  - Tablero Vue 3 + TypeScript + Vite alineado al Design System DevSecOps de QA-11X (tema oscuro por defecto `[data-theme="dark"]` y paridad completa modo claro `[data-theme="light"]` WCAG 2.1 AA, cero fuentes externas, cero `v-html`, cero componentes `.vue` huérfanos).
  - Autenticación por API Token en memoria (nunca persistido en `localStorage`), tarjetas KPI, tabla multi-repositorio filtrable, auto-refresco dual + botón explícito `[ 🔄 Refrescar ]`, exportaciones JSON/CSV y vista de detalle por repositorio con historial de atestaciones, tendencias SARIF, supresiones y verificación WORM.
  - Proxy `nginxinc/nginx-unprivileged:1.27-alpine` endurecido con cabeceras OWASP OSHP estrictas (CSP sin `unsafe-inline`, HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`).
- **CLI Local de Ingesta Rule Zero (`scripts/hub-ingest.sh`):**
  - Wrapper ejecutable (`100755`) en Docker ejecutando un cliente Python 3.15 stdlib con `Idempotency-Key` determinista y lectura de token desde env o archivo `0600` (nunca en `argv`).
- **Arquitectura FINOS CALM y Certificación QA-11X Enterprise:**
  - `architecture/qa-11x-hub.calm.json` declarando 5 nodos, 4 relaciones y los 7 controles bloqueantes 11X.
  - Pirámide completa QA en Docker Rule Zero: `ruff` (`CC <= 5`), `mypy --strict`, Pytest (`>= 95%` líneas y ramas), pruebas reales PG17 RLS/WORM, ESLint/Prettier/`vue-tsc`, Vitest (`>= 95%`), Playwright Screenplay + `@axe-core/playwright` (0 violaciones WCAG en oscuro y claro), contratos BDD Karate Labs y ShellCheck/`shfmt`/BATS/`kcov`.
  - Flujo `.github/workflows/ci.yml` solo-pruebas (`QA-GIT-GATE-01`, Actions fijadas por SHA-40, `contents: read`, `persist-credentials: false`).
