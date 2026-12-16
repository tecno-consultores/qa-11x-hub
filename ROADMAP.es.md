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
> 3. **Historial Entregado (`v0.1.0`, `v0.2.0`, `v0.3.0`, `v1.0.0` Freeze de Contratos y Checkpoint WORM, `v1.2.0` Ola 5 Tendencias, Ingesta de Mutación y Cosign en Python Puro):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

> _No hay hitos activos ni planificados en cola actualmente (`v1.2.0` Ola 5 graduado; consulta [`CHANGELOG.es.md`](CHANGELOG.es.md) y [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) para el estado del ecosistema)._

---

## 🧪 Diseño del Laboratorio

### Estructura y Perfil de Ejecución

- Embebido en `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py,verify_lab_live.py}` — **cero repositorio `-lab` separado**.
- **`make qa-lab` (`< 60s`, offline por defecto):** ejecuta `verify_lab.py` en `sinfallas/base-python-uv:3.15@sha256:...` no-root con `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true --read-only` y `QA_MAX_CONCURRENT_CONTAINERS=1`, montando el repositorio `:ro` en `/workspace` y copiando fixtures a `/tmp` con verificación Zero-Footprint. Valida los analizadores de dominio (`attestation.py`, `sarif.py`, `fleet_lock.py`, `governance.py`), `hub-ingest.sh --dry-run` y `publicar-docker-hub.sh --dry-run`.
- **`make qa-lab-live` (perfil opt-in separado):** levanta Compose aislado (`internal: true`, `QA_OFFLINE=1`) para pruebas vivas de PG17 `FORCE RLS` (`NOBYPASSRLS`) en las 10 tablas, inmutabilidad WORM, idempotencia/rate-limiting en KeyDB (`429`), revocación de tokens (`401`) y aislamiento de `/metrics`.

### Fixtures Trimodales

- **Virgen:** tenant vacío con `0` repositorios registrados, ledger WORM vacío y resumen ejecutivo limpio (`merge_ready_pct: 0.0`).
- **Nominal:** repositorio registrado con `pr_verdict_attestation.json` firmado (`schema_version: 1`, `manifest_sha256: null`), SARIF v2.1.0 limpio con `partialFingerprints`, `dist/fleet.lock.json` real de `qa-11x-fleet-sync` (`schema_version: "1.0"`), `.qa-11x.json` (`schemaVersion: 3`), `bundle-manifest.json` (`schema_version: 1`) y `ci_gate_result.json` (`schema_version: "1.0.0"`).
- **Degradado:** SARIF con `snippet` y secreto sintético `Bearer` (`SEC-06`), firma HMAC alterada (`422` + registro WORM de rechazo), `fleet.lock.json` con drift o sin certificar y supresión SARIF marcada `status: "rejected"`.

### Mutantes Adversarios y Regresiones

- **Mutantes de Dominio:** intento de lectura/revocación cross-tenant en PG17 RLS (`NOBYPASSRLS`), `UPDATE`/`DELETE` sobre `audit_log_worm`, `Idempotency-Key` con payload en conflicto (`409`), escalada de privilegios `ingestor`/`auditor` (`403`), token pasado por `argv` y claves JSON duplicadas (`*.badjson`).
- **Regresiones Cross-Repo Permanentes:** **R1** (`manifest_sha256: null` aceptado en repos consumidores), **R2** (`fleet.lock.json` v1.0 nativo de `qa-11x-fleet-sync` ingerido sin HTTP 422) y **R6** (supresión SARIF `status: "rejected"` contada como hallazgo activo, `float()` seguro, `--strip-snippets` pre-POST + bloqueo server-side `SEC-06`).

---

## 🔗 Contratos de Integración y No-Regresión

### Contratos Consumidos

- **`pr_verdict_attestation.json`** (Dueño: `qa-testing-blueprints`, `schema_version: 1`): JSON canónico + `attestation_sha256` + `hmac_sha256` opcional; `manifest_sha256: str | null` (R1).
- **`*.sarif`** (Dueño: `qa-testing-blueprints`, SARIF `2.1.0`): perfil único de 4 severidades (`CRITICAL|HIGH|MEDIUM|LOW`), ignorar `status: "rejected"`, `partialFingerprints`, cero fragmentos de código (`SEC-06`) (R6).
- **`.qa-11x.json`** (Dueño: `qa-testing-blueprints`, `schemaVersion: 3`): tier del repositorio, stacks y versión QA-11X.
- **`dist/fleet.lock.json`** (Dueño: `qa-11x-fleet-sync`, `schema_version: "1.0"`): `manifest_sha256`, `certified_at`, `images[]` con booleano `certified` (R2).
- **`ci_gate_result.json`** (Dueño: `qa-11x-ci-adapters`, `schema_version: "1.0.0"`): resumen JSON escapado de puerta CI.
- **`bundle-manifest.json`** (Dueño: `qa-11x-compliance-bundle`, `schema_version: 1`): veredicto de cumplimiento y resumen de digests solo-metadata.

### Contratos Producidos

- **API REST HTTP (`/api/v1/*`):** `/health`, `/api/v1/repositories` (`GET`/`POST`, `/{id}`, `/{id}/hmac-key`), `/api/v1/ingest/{attestation,sarif,fleet-lock,metadata,compliance-manifest,ci-gate}`, `/api/v1/dashboard/summary`, `/api/v1/exports/compliance?format=json|csv`, `/api/v1/audit-log` (+ `/verify-chain`, `/checkpoint` en `v1.0.0`) y `/api/v1/tokens/{token_id}/revoke`.
- **CLI Rule Zero (`scripts/hub-ingest.sh` y `scripts/publicar-docker-hub.sh`):** wrappers ejecutables (`100755`, `QA-GIT-MODE-01`) para ingesta determinista y publicación local multi-arch en Docker Hub (`QA-GIT-GATE-01`).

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
