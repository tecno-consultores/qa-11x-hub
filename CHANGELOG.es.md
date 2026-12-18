<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios

Todos los cambios relevantes de `qa-11x-hub` se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

## [1.2.1] - 2026-12-18

### Agregado
- **Estabilización Ola 5.5 (`v1.2.1`, `C-02`, `H-03`, `H-04`, `M-05`, `M-07`, `L-02`):**
  - Activada verificación Cosign server-side fail-closed directa (cero columnas extra), verificación `.hmac` en `fleet.lock.json`, selección de hash DSSE según curva y retiro de `LegacyFleetLockSchema` (`C-02`).
  - Endurecido despliegue de producción (`docker-compose.prod.yml` ACL KeyDB + `internal: true`, `frontend/Dockerfile` no-root `USER 101` + `read_only`, `uvicorn --proxy-headers`, prueba Nginx `429`, `+6` escenarios Karate v1.2.0, RLS PG17 en vivo y Playwright `TrendsPanel` SVG/360px) (`H-04`).
  - Activadas pruebas de mutación L08 (`mutmut` target `qa-mutation` + `backend/tests/test_mutation_hardening.unit.py`, **`MSI=92.32%`** sobre `cosign.py`, `attestation.py`, `rbac.py`), añadidos `lefthook.yml`, `.agents/boundaries.json`, `{backend,frontend}/README.{md,es.md}` bilingües, CALM `QA-11X v3.23` y `--json`/`--limit`/`--full` en `scripts/hub-ingest.sh` (`53/53` Pytest `98.41%`, `12/12` BATS `99.12%` kcov, `qa-lab` `0.05s`, Graphify AST `2,052` nodos / `0` violaciones).
- **Mandato #5 — Economía Estricta de Tokens para Agentes IA (`QA-AI-TOKEN-ECON-01`, `scripts/hub_ingest_client.py`, `tests/lab/verify_lab.py`):**
  - Migrada la salida stdout de `hub_ingest_client.py` a JSON compacto minificado libre de ANSI (`PASS <= 2 KB`) con truncamiento acotado de `results` (`--limit` por defecto `20`, opt-in `--full`, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`).
  - Añadidas aserciones offline `QA-AI-TOKEN-ECON-01` (`PASS <= 2 KB`, `FAIL` masivo `<= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) en `tests/lab/verify_lab.py`.

## [1.2.0] - 2026-12-16

### Agregado
- **Hito Ola 5 Graduado (`v1.2.0`) — Analítica de Tendencias, Ingesta de Mutación Consumer-First y Verificación Cosign en Python Puro (`SPEC-HUB-V120-TRENDS-COSIGN` `REQ-001`–`REQ-006`):**
  - **Ingesta de Mutación Consumer-First (`I1`, `REQ-001`):** Extendido `CiGateResultSchema` (`backend/src/qa_hub/domain/governance.py`, conservando `extra="forbid"` y `schema_version: "1.0.0"`) y `CiGateRun` con campos aditivos opcionales `mutation_msi_pct` (`0..100`) y `mutation_mode` (`full` | `incremental`) preservando `100%` de retrocompatibilidad con payloads `v1.0.0`.
  - **Migración Alembic PG17 `20261216_0003` (`REQ-002`):** Añadidas columnas nulables estrictamente aditivas (`repositories.cosign_public_key_pem`, `attestations.{cosign_status,cosign_bundle_sha256}`, `compliance_manifests.{cosign_status,cosign_bundle_sha256}`, `ci_gate_runs.{mutation_msi_pct,mutation_mode}`, `sarif_findings.resolved_at`), tabla histórica aislada por tenant `fleet_snapshots` (`ENABLE` + `FORCE ROW LEVEL SECURITY` + `CREATE INDEX CONCURRENTLY`, `11/11` tablas RLS) y columnas aditivas en `v_tenant_repository_posture` — certificada con `alembic check` (`0` deriva) y `Squawk` PG17 Gate 7 (`0` bloqueos `HIGH`).
  - **Verificación Cosign en Servidor en Python Puro (`REQ-003`):** Añadido `backend/src/qa_hub/domain/cosign.py` (`cryptography` ECDSA/Ed25519 + DSSE, `0` subprocesos, `0` llamadas externas a red/Rekor), `POST /api/v1/repositories/{repo_id}/cosign-key` (rechazando `PRIVATE KEY` con `HTTP 422` `SEC-06`), verificación de sidecar desacoplado `X-QA11X-Cosign-Bundle` / `cosign_bundle` en `/api/v1/ingest/{attestation,compliance-manifest,fleet-lock}` (`VERIFIED_COSIGN` o fail-closed `HTTP 422` `INVALID_COSIGN` + registro WORM), y soporte `--cosign-bundle` en `scripts/hub-ingest.sh` (`100755`, `QA-CLI-DUAL-UX-01`) y `scripts/hub_ingest_client.py`.
  - **APIs de Tendencias de Solo Lectura Aisladas por Tenant (`REQ-004`):** Añadidos `GET /api/v1/trends/{summary,sarif-mttr,coverage-msi,fleet-drift}?window=30d|90d|180d[&repo_id=...]` bajo PG17 `FORCE RLS` (`404` en `repo_id` de otro tenant, `422` en ventana inválida, `0` código fuente) con cálculo exacto de MTTR vía `sarif_findings.resolved_at`, curvas de cobertura+MSI, historial `fleet_drift_count` y conteo Cosign vs HMAC.
  - **Gráficas SVG Puras Cero-CDN en Vue 3 e Insignia Cosign (`REQ-005`):** Añadidos `TrendSparkChart.vue` (`<svg role="img" aria-label>` + tabla de datos accesible alternable, cero `style` inline, cero `v-html`, cero CDN) y `TrendsPanel.vue` (ventanas `30d`/`90d`/`180d`) en `DashboardView.vue` y `RepoDetailView.vue`, junto con insignias **Cosign Verified** (`getCosignBadge`) y columna MSI — certificados con `0` violaciones WCAG 2.1 AA en modo Oscuro y Claro (`Playwright + Axe` a `1280x720`), `0` componentes `.vue` huérfanos (`9` verificados) y `0` endpoints API huérfanos (`23` rutas ↔ `11` llamadas UI).
  - **Congelación de Contratos y Rotación de Imágenes (`REQ-006`):** Regenerado `docs/schemas/openapi-v1.json` (`1.2.0`, `21` rutas, estrictamente aditivo), actualizado `architecture/qa-11x-hub.calm.json` (`1.2.0`), rotado `sinfallas/base-python-uv:3.15` a `@sha256:b7b2fe03...` (`squawk`/`cosign`/`zizmor`), y superada toda la pirámide 11X (`98.20%` ramas backend, `95.98%` ramas frontend, `99.07%` kcov Bash, Karate `5/5`, Playwright+Axe `2/2`, PG17 RLS vivo + `verify_lab.py` `0.04s`).

## [1.0.0] - 2026-12-15

### Agregado
- **Hito 3 Graduado (`v1.0.0`) — Freeze de Contratos v1, Checkpoints WORM Verificables y Certificación del Ecosistema (`SPEC-ECOSYSTEM-WAVE3-STEP12-V100-FREEZE` `REQ-002`):**
  - Añadido endpoint `GET /api/v1/audit-log/checkpoint` aislado por tenant vía PG17 `FORCE RLS` (`AuditCheckpointOut`, `schema_version: "1.0.0"`, `seq_num`, `entry_count`, `latest_hash`, `checkpoint_sha256` canónico y `generated_at_utc`) para verificación offline de auditores, integrado en Vue 3 (`DashboardView.vue` y `apiClient.ts` `fetchWormCheckpoint`, `0` endpoints API huérfanos).
  - Congelado el contrato canónico OpenAPI v1 (`docs/schemas/openapi-v1.json`, `16` rutas, `32` esquemas, política de deprecación `1-minor-additive-only`) protegido por `backend/tests/test_v100_contracts.unit.py` y el laboratorio embebido `tests/lab/verify_lab.py`.
  - Actualizados backend, frontend, modelo FINOS CALM `architecture/qa-11x-hub.calm.json`, `scripts/publicar-docker-hub.sh` y valores por defecto de `docker-compose.prod.yml` a `1.0.0` (`HUB_LATEST_QA11X_VERSION=3.21.0`), migrados `backend/Dockerfile` y `frontend/Dockerfile` a builds multi-arch `FROM --platform=$BUILDPLATFORM` verificados por hash sin QEMU, y publicadas en Docker Hub las imágenes multi-arch (`linux/amd64`, `linux/arm64`) `sinfallas/qa-11x-hub-api:1.0.0@sha256:771235798ae6dbb94f2740a26151ed2b8bf9d8de9eb476088453b26a68934492` y `sinfallas/qa-11x-hub-web:1.0.0@sha256:6c09185cd44f1fef37a17e0a6bb0e035770649c934d69ab62f410d655340a969`.

## [0.3.0] - 2026-12-14

### Agregado
- **Hito 1 Graduado (`v0.2.0`) — Interoperabilidad P0, Hardening Cero-Código y Laboratorio Embebido:**
  - Compatibilidad `R1` en `backend/src/qa_hub/domain/attestation.py`, modelos ORM y migración Alembic `20261214_0002`: admite `manifest_sha256: str | None` (`64-hex` minúscula cuando no es nulo) y porcentajes `diff_coverage` opcionales manteniendo la verificación canónica SHA-256 y HMAC-SHA256 en modo fail-closed (HTTP `422` + registro WORM de rechazo).
  - Migración `R2` en `backend/src/qa_hub/domain/fleet_lock.py`: ingiere `dist/fleet.lock.json` canónico de `qa-11x-fleet-sync` (`schema_version: "1.0"`, `manifest_sha256`, `certified_at`, `images[].{id, group, repo, tag, digest, platforms, certified, source_dir?}`), conservando los campos legacy `fleet_version`/`status` como deprecados durante `1` versión minor.
  - Alineación `R6` SARIF v2.1.0 en `backend/src/qa_hub/domain/sarif.py`: precedencia unificada de 4 niveles (`CRITICAL|HIGH|MEDIUM|LOW`, mapeando `INFO -> LOW`), parseo `float()` finito protegido, exclusión de supresiones con `status: "rejected"` y bloqueo compartido `SEC-06` (`backend/src/qa_hub/domain/_sec06.py`) contra snippets y secretos.
  - Nuevo endpoint `POST /api/v1/ingest/metadata` (Bearer + `Idempotency-Key` + PG17 `FORCE RLS` + WORM) para actualizar la postura `.qa-11x.json` v3 (`declared_tier`, `qa11x_version`, `stacks`), eliminando además el truncado silencioso a `100` repositorios en los KPIs y exportaciones JSON/CSV de `backend/src/qa_hub/services/dashboard_service.py`.
  - Endurecimiento de CLI y runtime: `scripts/hub_ingest_client.py` + `scripts/hub-ingest.sh` (`100755`) con `--strip-snippets`, rechazo de claves JSON duplicadas (`object_pairs_hook`) y `--ca-bundle` TLS; middleware ASGI `StrictJsonBodyMiddleware`; `client_max_body_size 3m;` y `/metrics` `404` en `frontend/nginx/default.conf`; aislamiento `owner`-only de `/metrics` en FastAPI; rate-limiting en KeyDB (`HTTP 429` + `Retry-After` + OSHP) en fallos `401` e `/api/v1/ingest/*`; `HUB_LATEST_QA11X_VERSION=3.20.1`; bloqueo fail-closed en `APP_ENV=production` frente a secretos por defecto.
  - Flujo local multi-arch (`linux/amd64,linux/arm64`) para Docker Hub (`scripts/publicar-docker-hub.sh` modo `100755`, `make publish-docker-dry` / `make publish-docker` estrictamente local bajo `QA-GIT-GATE-01`, cero push en CI) y `docker-compose.prod.yml` fijado por `@sha256:`. *Nota operativa: la publicación viva en Docker Hub de `sinfallas/qa-11x-hub-api` y `sinfallas/qa-11x-hub-web` requiere creación manual previa de ambos repositorios por el operador y ejecución local de `make publish-docker`.*
  - Laboratorio embebido offline (`tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}`, `make qa-lab` `< 60s` `--network none` Zero-Footprint) y laboratorio vivo Compose aislado (`tests/lab/verify_lab_live.py`, `docker-compose.lab-live.yml`, `make qa-lab-live`, `QA_OFFLINE=1`, `internal: true`).
  - Especificación EARS `APPROVED` [`docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md`](docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md), `"ROADMAP.md": "enabled"` en `.qa-11x.json`, modelo CALM `1.2` actualizado, corrección de `2` enlaces obsoletos `tecno-consultores/*` y bloque unificado de `10` repositorios en `README.{md,es.md}`.
- **Hito 2 Graduado (`v0.3.0`) — Deduplicación SARIF, Ingesta Metadata de Cumplimiento y Revocación de Tokens:**
  - Deduplicación SARIF entre escaneos mediante `partialFingerprints.primaryLocationLineHash` (con fallback determinista `SHA-256(ruleId|uri|startLine)`) y rastreo de envejecimiento de supresiones `qa-11x-ignore` en `sarif_findings` (PG17 `FORCE RLS`, `0` código fuente), visible en `RepoDetailView.vue`.
  - `POST /api/v1/ingest/compliance-manifest` (Bearer + `Idempotency-Key` + WORM) verificando `manifest_sha256` canónico y `hmac_sha256` opcional vía Vault sobre `bundle-manifest.json` solo-metadata (`schema_version: 1`, `0` código fuente) en `compliance_manifests`.
  - `POST /api/v1/ingest/ci-gate` (Bearer + `Idempotency-Key` + WORM) registrando `ci_gate_result.json` (`schema_version: "1.0.0"`) en `ci_gate_runs` y reflejando su estado en el detalle del repositorio y exportaciones JSON/CSV.
  - Revocación de tokens API con alcance `owner` mediante `POST /api/v1/tokens/{token_id}/revoke` (Bearer `owner` + `Idempotency-Key` + WORM) y comando CLI `python3 -m qa_hub.bootstrap revoke-token`, manteniendo el almacenamiento hasheado SHA-256 en reposo.
  - Pirámide de pruebas 11X co-evolucionada (`pytest >= 95%`, integración PG17 RLS de 10 tablas, Vitest `>= 95%`, Playwright+Axe Oscuro/Claro WCAG 2.1 AA, Karate BDD `201`/`200`/`409`/`403`/OSHP, BATS + `kcov` rootless `>= 95%`) con trazabilidad literal `REQ-001`..`REQ-009`.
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
