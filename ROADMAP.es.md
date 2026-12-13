<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Hoja de Ruta Viva Maestra (`ROADMAP.es.md`) — `qa-11x-hub`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** `qa-11x-hub` (`tecno-consultores/qa-11x-hub`)  
**Plano de Control del Ecosistema:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Arquitectura:** Portal de gobernanza self-hosted multi-tenant con FastAPI + PostgreSQL 17 `FORCE RLS` (`NOBYPASSRLS`) + ledger WORM SHA-256 + KeyDB + Vue 3 (`0` subida de código fuente, soberanía `100%` local)  
**Tier Activo y Stacks:** `enterprise` · `fastapi`, `vue3`, `bash-scripts`

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A — Estándar QA-11X):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que mantenedores y agentes IA vean siempre las prioridades vigentes sin ruido histórico de tokens.
> 2. Al alcanzar el `100%` en un hito, resume los entregables bajo `## [Unreleased]` en [`CHANGELOG.es.md`](CHANGELOG.es.md) (y su par canónico `CHANGELOG.md`), y gradúalo fuera de `ROADMAP.md` / `ROADMAP.es.md`.
> 3. **Historial Entregado (`v0.1.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance y Versión Objetivo | Prioridad, Ola y Dependencias | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 1** | `v0.2.0` — Interoperabilidad P0, Hardening Cero-Código y Lab Embebido | P0 · Ola 2 · Deps: `qa-11x` (Ola 1), `qa-11x-fleet-sync` `v0.2.0` | ⏳ Pendiente | 0% |
| **Hito 2** | `v0.3.0` — Deduplicación SARIF, Ingesta Metadata de Compliance y Revocación de Tokens | P1 · Ola 2–3 · Deps: Hito 1, `qa-11x-ci-adapters` `v0.2.0`, `qa-11x-compliance-bundle` `v0.2.0` | ⏳ Pendiente | 0% |
| **Hito 3** | `v1.0.0` — Freeze de Contratos v1, Checkpoints WORM Verificables y E2E del Ecosistema | P2 · Ola 3 · Deps: Hito 2, `qa-11x-lab` `E2E-01`/`E2E-02` | ⏳ Pendiente | 0% |

---

## ⏳ Hito 1: `v0.2.0` — Interoperabilidad P0, Hardening Cero-Código y Lab Embebido

### Entregables

- [ ] Corregir compatibilidad de `pr_verdict_attestation.json` en repos consumidores (R1): admitir `manifest_sha256: str | None` en `backend/src/qa_hub/domain/attestation.py` manteniendo la verificación canónica SHA-256 y HMAC-SHA256 por repositorio en modo fail-closed (`schema_version: 1`).
- [ ] Migrar `backend/src/qa_hub/domain/fleet_lock.py` al contrato canónico `dist/fleet.lock.json` de `qa-11x-fleet-sync` (`schema_version: "1.0"`, `manifest_sha256`, `certified_at`, `images[].{id, group, repo, tag, digest, platforms, certified, source_dir?}`) (R2), conservando campos legacy `fleet_version`/`status` como deprecados durante 1 versión minor.
- [ ] Alinear `backend/src/qa_hub/domain/sarif.py` al perfil único QA-11X SARIF v2.1.0 (R6): precedencia `result.properties.severity > result.properties.security-severity > rule.properties > level`, 4 severidades normalizadas (`CRITICAL|HIGH|MEDIUM|LOW`), parseo `float()` protegido, ignorar supresiones con `status: "rejected"` y mantener el bloqueo server-side `SEC-06` de `snippet`/`contextRegion`/`contents`/`rendered` y secretos.
- [ ] Endurecer `scripts/hub_ingest_client.py` y `scripts/hub-ingest.sh` (`QA-GIT-MODE-01` `100755`): añadir sanitizador pre-POST `--strip-snippets`, rechazar claves JSON duplicadas (`object_pairs_hook`) y soportar verificación TLS opcional `--ca-bundle`.
- [ ] Añadir `POST /api/v1/ingest/metadata` (Bearer + `Idempotency-Key`) para actualizar la postura de `.qa-11x.json` (`schemaVersion: 3`: `declared_tier`, `qa11x_version`, `stacks`) en repositorios existentes, y eliminar el truncado silencioso a 100 repositorios en los KPIs y exportaciones JSON/CSV de `dashboard_service.py`.
- [ ] Aplicar hardening operativo: fijar `client_max_body_size 3m;` en `frontend/nginx/default.conf` (coherente con `HUB_MAX_SARIF_BYTES = 2 MiB`), actualizar `HUB_LATEST_QA11X_VERSION` por defecto de `3.20.0` a `3.20.1` en `docker-compose.yml`, activar rate-limiting en KeyDB ante fallos `401` e `/api/v1/ingest/*`, fallar cerrado en `APP_ENV=production` frente a valores por defecto de `HUB_VAULT_KEY`/`POSTGRES_PASSWORD` y aislar `/metrics` de exposición sin autenticación.
- [ ] Redactar especificación EARS `APPROVED` (`docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md`), habilitar `"ROADMAP.md": "enabled"` en `.qa-11x.json` (`tier: "enterprise"`), corregir `2` enlaces obsoletos `github.com/sinfallas/qa-11x-*` → `tecno-consultores/*` y sincronizar el bloque unificado de `10` repositorios en `README.{md,es.md}`.
- [ ] Añadir flujo local multi-arch (`linux/amd64` + `linux/arm64`) de publicación en Docker Hub (`scripts/publicar-docker-hub.sh`, `make publish-docker-dry` / `make publish-docker` estrictamente local bajo `QA-GIT-GATE-01`; prerrequisito: el operador crea los repositorios `sinfallas/qa-11x-hub-api` y `sinfallas/qa-11x-hub-web` en Docker Hub), entregar `docker-compose.prod.yml` pineado por `@sha256:` y coordinar el registro de ambas imágenes en `qa-11x-fleet-sync/fleet-manifest.json`.
- [ ] Implementar el laboratorio embebido offline en `tests/lab/` con `make qa-lab` (`< 60s`, `--network none`) y `make qa-lab-live` aislado (`QA_OFFLINE=1`, Compose `internal: true`).

### Criterios de Salida

- `make qa-all` y `make qa-lab` (`< 60s` offline, `QA_MAX_CONCURRENT_CONTAINERS=1`, Zero-Footprint) pasan en verde dentro de Docker no-root fijado por `@sha256:`.
- `make qa-lab-live` verifica PG17 `FORCE RLS` real (`NOBYPASSRLS`), inmutabilidad WORM e idempotencia/rate-limiting atómicos en KeyDB sobre red `internal: true` (`QA_OFFLINE=1`).
- Backend y frontend mantienen `>= 95%` de cobertura de líneas y ramas, `0` violaciones WCAG 2.1 AA (Oscuro/Claro) y `0` hallazgos HIGH/CRITICAL en STIG/OWASP/Trivy.

---

## ⏳ Hito 2: `v0.3.0` — Deduplicación SARIF, Ingesta Metadata de Compliance y Revocación de Tokens

### Entregables

- [ ] Deduplicar hallazgos SARIF entre escaneos usando `partialFingerprints` del núcleo (SHA-256 `ruleId|uri|startLine`) y rastrear el envejecimiento de supresiones `qa-11x-ignore` por repositorio sin almacenar código fuente (`SEC-06`).
- [ ] Añadir `POST /api/v1/ingest/compliance-manifest` (Bearer + `Idempotency-Key`) para ingerir únicamente metadata de `bundle-manifest.json` (`schema_version: 1`: `verdict`, `manifest_sha256`, `hmac_sha256` opcional y contadores resueltos) desde `qa-11x-compliance-bundle` con cero transferencia de código fuente.
- [ ] Añadir `POST /api/v1/ingest/ci-gate` (Bearer + `Idempotency-Key`) para persistir `ci_gate_result.json` (`schema_version: "1.0.0"`) de `qa-11x-ci-adapters` y reflejar su estado en el detalle del repositorio y exportaciones.
- [ ] Añadir revocación mínima de tokens API con alcance `owner` (comando CLI administrativo y endpoint mínimo `POST /api/v1/tokens/{token_id}/revoke` con `Idempotency-Key` y traza WORM), preservando el almacenamiento hasheado SHA-256 en reposo.

### Criterios de Salida

- La suite BDD Karate Labs valida `Idempotency-Key` (`201`/`200`/`409`), RBAC (`403`) y cabeceras OWASP OSHP en todos los endpoints nuevos.
- `make qa-all`, `make qa-lab` (`< 60s`) y `make qa-lab-live` (`QA_OFFLINE=1`) pasan con `0` regresiones en R1, R2 y R6.

---

## ⏳ Hito 3: `v1.0.0` — Freeze de Contratos v1, Checkpoints WORM Verificables y E2E del Ecosistema

### Entregables

- [ ] Congelar OpenAPI v1 y JSON Schemas versionados para todas las rutas `/api/v1/*` y sobres de ingesta con política formal de deprecación de al menos 1 versión minor.
- [ ] Añadir exportación verificable de checkpoints del ledger WORM (`GET /api/v1/audit-log/checkpoint`) exponiendo `seq_num`, `latest_hash` y digest canónico por tenant para verificación offline de auditores.
- [ ] Certificar la integración end-to-end cross-repo en `qa-11x-lab` `E2E-01` (`golden-chain-offline`, incluyendo `--with-live-hub` opt-in) y `E2E-02` (`adversarial-chain-fail-closed`) con confirmación Zero-Footprint.

### Criterios de Salida

- `qa-11x-lab` `E2E-01` y `E2E-02` pasan con `QA_MAX_CONCURRENT_CONTAINERS=1` y `0` mutaciones en los repositorios hermanos.
- Versión `v1.0.0` certificada localmente bajo `QA-GIT-GATE-01` (solo `git commit` local; cero auto-`git push` ni CI de despliegue).

---

## 🧪 Diseño del Laboratorio

### Estructura y Perfil de Ejecución

- Embebido en `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` — **cero repositorio `-lab` separado**.
- **`make qa-lab` (`< 60s`, offline por defecto):** ejecuta `verify_lab.py` en `sinfallas/base-python-uv:3.15@sha256:...` no-root con `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true` y `QA_MAX_CONCURRENT_CONTAINERS=1`, montando fixtures `:ro` hacia `/tmp` y verificando Zero-Footprint. Valida los analizadores de dominio (`attestation.py`, `sarif.py`, `fleet_lock.py`) y `hub-ingest.sh --dry-run`.
- **`make qa-lab-live` (perfil opt-in separado):** levanta Compose aislado (`internal: true`, `QA_OFFLINE=1`) para pruebas vivas de PG17 `FORCE RLS` (`NOBYPASSRLS`), inmutabilidad WORM e idempotencia/rate-limiting en KeyDB.

### Fixtures Trimodales

- **Virgen:** tenant vacío con `0` repositorios registrados, ledger WORM vacío y resumen ejecutivo limpio (`merge_ready_pct: 0.0`).
- **Nominal:** repositorio registrado con `pr_verdict_attestation.json` firmado (`schema_version: 1`, `manifest_sha256: null`), SARIF v2.1.0 limpio con `partialFingerprints`, `dist/fleet.lock.json` real de `qa-11x-fleet-sync` (`schema_version: "1.0"`) y `.qa-11x.json` (`schemaVersion: 3`).
- **Degradado:** SARIF con `snippet` y secreto `Bearer` (`SEC-06`), firma HMAC alterada (`422` + registro WORM de rechazo), `fleet.lock.json` con drift o sin certificar y supresión SARIF marcada `status: "rejected"`.

### Mutantes Adversarios y Regresiones

- **Mutantes de Dominio:** intento de lectura cross-tenant en PG17 RLS (`NOBYPASSRLS`), `UPDATE`/`DELETE` sobre `audit_log_worm`, `Idempotency-Key` con payload en conflicto (`409`), escalada de privilegios `ingestor`/`auditor` (`403`), token pasado por `argv` y claves JSON duplicadas.
- **Regresiones Cross-Repo Permanentes:** **R1** (`manifest_sha256: null` aceptado en repos consumidores), **R2** (`fleet.lock.json` v1.0 nativo de `qa-11x-fleet-sync` ingerido sin HTTP 422) y **R6** (supresión SARIF `status: "rejected"` contada como hallazgo activo, `float()` seguro, `--strip-snippets` pre-POST + bloqueo server-side `SEC-06`).

---

## 🔗 Contratos de Integración y No-Regresión

### Contratos Consumidos

- **`pr_verdict_attestation.json`** (Dueño: `qa-testing-blueprints`, `schema_version: 1`): JSON canónico + `attestation_sha256` + `hmac_sha256` opcional; `manifest_sha256: str | null` (R1).
- **`*.sarif`** (Dueño: `qa-testing-blueprints`, SARIF `2.1.0`): perfil único de 4 severidades (`CRITICAL|HIGH|MEDIUM|LOW`), ignorar `status: "rejected"`, `partialFingerprints`, cero fragmentos de código (`SEC-06`) (R6).
- **`.qa-11x.json`** (Dueño: `qa-testing-blueprints`, `schemaVersion: 3`): tier del repositorio, stacks y versión QA-11X (`v0.2.0`).
- **`dist/fleet.lock.json`** (Dueño: `qa-11x-fleet-sync`, `schema_version: "1.0"`): `manifest_sha256`, `certified_at`, `images[]` con booleano `certified` (R2).
- **`ci_gate_result.json`** (Dueño: `qa-11x-ci-adapters`, `schema_version: "1.0.0"`): resumen JSON escapado de puerta CI (`v0.3.0`).
- **`bundle-manifest.json`** (Dueño: `qa-11x-compliance-bundle`, `schema_version: 1`): veredicto de cumplimiento y resumen de digests solo-metadata (`v0.3.0`).

### Contratos Producidos

- **API REST HTTP (`/api/v1/*`):** `/health`, `/api/v1/repositories` (`GET`/`POST`, `/{id}`, `/{id}/hmac-key`), `/api/v1/ingest/{attestation,sarif,fleet-lock}` (+ `metadata` en `v0.2.0`, `compliance-manifest`/`ci-gate` en `v0.3.0`), `/api/v1/dashboard/summary`, `/api/v1/exports/compliance?format=json|csv`, `/api/v1/audit-log` (+ `/verify-chain`, `/checkpoint` en `v1.0.0`) y endpoint mínimo `/api/v1/tokens/{token_id}/revoke` (`v0.3.0`).
- **CLI Rule Zero (`scripts/hub-ingest.sh`):** wrapper Docker ejecutable (`100755`, `QA-GIT-MODE-01`) que deriva `Idempotency-Key` determinista con `--strip-snippets` y carga de tokens `0600`.

### Reglas de Compatibilidad y No-Regresión

- **Cero Subida de Código Fuente (`SEC-06`):** Hub jamás acepta, almacena ni transmite archivos de código fuente, snippets SARIF ni secretos sin redactar.
- **Rule Zero y Soberanía Local (`QA-GIT-GATE-01`):** toda ejecución corre en Docker no-root fijado por `@sha256:` (`0` `docker.sock`, `QA_MAX_CONCURRENT_CONTAINERS=1`); CI ejecuta solo verificación y nunca publica ni hace push.
- **Evolución Aditiva de Esquemas:** los tipos int/str de `schema_version` existentes permanecen congelados; el formato legacy de `fleet.lock.json` se conserva como deprecado durante 1 versión minor.

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **Parser OSCAL completo o motor VEX duplicado:** pertenecen exclusivamente a `qa-11x-compliance-bundle`; `qa-11x-hub` ingiere únicamente metadata ligera de `bundle-manifest.json`.
- **Gestión SaaS de usuarios, SSO/OIDC o CRUD web de identidades:** `qa-11x-hub` sigue siendo un portal self-hosted ligero basado en tokens API hasheados por tenant y RBAC en capa de servicio.
- **Alojamiento de código fuente, blobs binarios u orquestación remota de escáneres:** Hub agrega exclusivamente metadata firmada de QA-11X (`SEC-06`).
- **Nuevas tools MCP en `@sinfallas/mcp-qa-11x`:** las 20 tools MCP canónicas y los límites de `_budgets.py` permanecen intactos.
- **Despliegues automáticos CI, publicación de imágenes o `git push` automático:** prohibidos por `QA-GIT-GATE-01`.
