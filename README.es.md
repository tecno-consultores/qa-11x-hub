<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-hub`

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![FastAPI + PG17 RLS](https://img.shields.io/badge/Backend-FastAPI_%2B_PG17_RLS-22d3ee.svg)](backend/)
[![Vue 3 + TypeScript](https://img.shields.io/badge/Frontend-Vue_3_%2B_TS-46b074.svg)](frontend/)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero-y-soberanía-local)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/qa-11x/repos/qa-11x-hub/)**

**Portal auto-hospedado de gobernanza DevSecOps multi-repositorio y atestación criptográfica para el ecosistema [QA-11X](https://github.com/tecno-consultores/qa-11x).**

`qa-11x-hub` consolida la postura de calidad, seguridad y cumplimiento entre múltiples organizaciones y repositorios **sin subir jamás código fuente**. Ingiere y verifica criptográficamente los artefactos firmados producidos por la suite QA-11X (`pr_verdict_attestation.json`, SARIF v2.1.0, metadatos `.qa-11x.json` v3, `dist/fleet.lock.json` v1.0 de `qa-11x-fleet-sync`, `bundle-manifest.json` v1 de `qa-11x-compliance-bundle` y `ci_gate_result.json` v1.0.0 de `qa-11x-ci-adapters`) sobre una arquitectura endurecida multi-tenant con PostgreSQL 17 RLS + FastAPI + KeyDB + Vue 3.

---

## Capacidades Principales

- **Cero Subida de Código Fuente (`SEC-06`):** Solo viajan metadatos estructurados, resúmenes SARIF, métricas de cobertura y manifiestos firmados — nunca archivos fuente, fragmentos de código (`snippet`/`contextRegion`/`contents`/`rendered`) ni secretos. Tanto la API como la CLI rechazan claves JSON duplicadas en modo fail-closed.
- **Verificación Criptográfica de Atestaciones y Cumplimiento (`R1`):** Valida firmas canónicas `attestation_sha256` y `hmac_sha256` por repositorio (`hmac.compare_digest`) con claves cifradas en bóveda AES-256-GCM, admitiendo `manifest_sha256: string | null` en repos consumidores sin `manifest.json` raíz, y verifica `manifest_sha256`/`hmac_sha256` opcional sobre `bundle-manifest.json` solo-metadata (`schema_version: 1`).
- **Deduplicación SARIF v2.1.0 y Envejecimiento de Supresiones (`R6`):** Aplica la precedencia unificada de 4 niveles (`CRITICAL|HIGH|MEDIUM|LOW`, ignorando supresiones `status: "rejected"`), deduplica hallazgos entre escaneos mediante `partialFingerprints.primaryLocationLineHash` y rastrea el envejecimiento de `qa-11x-ignore` sin almacenar código fuente.
- **Deriva de Flota Canónica y Puertas CI (`R2`):** Ingiere `dist/fleet.lock.json` canónico de `qa-11x-fleet-sync` (`schema_version: "1.0"`, conservando `fleet_version`/`status` legacy como deprecados durante 1 versión minor) junto con metadatos `.qa-11x.json` v3 (`POST /api/v1/ingest/metadata`) y `ci_gate_result.json` (`POST /api/v1/ingest/ci-gate`).
- **Aislamiento Multi-Tenant y Hardening Operativo:** PostgreSQL 17 `FORCE ROW LEVEL SECURITY` en las 10 tablas (`app_runtime_user` `NOSUPERUSER NOBYPASSRLS`, hook `after_begin`, vistas `security_invoker = true`, ledger WORM `audit_log_worm` encadenado con SHA-256), rate-limiting en KeyDB ante fallos `401` e `/api/v1/ingest/*`, revocación de tokens API con alcance `owner` (`POST /api/v1/tokens/{token_id}/revoke` + CLI administrativa), aislamiento de `/metrics` (denegado en Nginx y restringido a `owner`), arranque fail-closed en `APP_ENV=production` frente a secretos por defecto, y exportaciones KPI/CSV/JSON completas sin truncado a 100 repositorios.
- **CLI Local Idempotente (`scripts/hub-ingest.sh`):** Wrapper Docker ejecutable (`100755`) con `--strip-snippets`, rechazo de claves JSON duplicadas, verificación TLS `--ca-bundle` opcional y cabeceras `Idempotency-Key` deterministas.

---

## Rule Zero y Soberanía Local

- **Control 100% Local / Auto-Hospedado (`QA-GIT-GATE-01`):** Sin dependencia SaaS, sin GitHub Actions de despliegue/publicación ni `git push` automático. La publicación multi-arch en Docker Hub (`sinfallas/qa-11x-hub-api` y `sinfallas/qa-11x-hub-web` para `linux/amd64,linux/arm64`) se ejecuta estrictamente desde la estación local del operador mediante `make publish-docker-dry` / `make publish-docker`, junto con `docker-compose.prod.yml` pineado por `@sha256:`.
- **Cero Contaminación del Host (`Rule Zero`):** Todo el linting, type-checking, migraciones, pruebas unitarias/integración/BDD/E2E, laboratorios embebidos y ejecución local corren dentro de contenedores Docker efímeros no-root fijados por `@sha256:` y serializados a `QA_MAX_CONCURRENT_CONTAINERS=1`.

---

## Arquitectura y Compuerta de Calidad (Standard QA-11X Enterprise)

- **Modelo de Arquitectura FINOS CALM:** [`architecture/qa-11x-hub.calm.json`](architecture/qa-11x-hub.calm.json)
- **Especificación EARS Activa:** [`docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md`](docs/specs/features/v020-interop-hardening-and-dockerhub.spec.md)

```bash
# Stack local de evaluación (100% Docker, enlazado a 127.0.0.1)
cp .env.example .env && chmod 600 .env
make up

# Ingerir artefactos firmados vía CLI Rule Zero (soporta --strip-snippets y --ca-bundle)
./scripts/hub-ingest.sh \
  --hub-url http://127.0.0.1:8080 \
  --repo-slug tecno-consultores/qa-11x \
  --attestation ../qa-testing-blueprints/.agents/artifacts/pr_verdict_attestation.json \
  --sarif ../qa-testing-blueprints/.agents/artifacts/qa-11x-audit.sarif \
  --strip-snippets

# Verificación serializada completa, laboratorio embebido offline y lab vivo RLS/WORM/KeyDB
make qa-all             # lint, unit (>=95%), integración, Karate BDD, Playwright+Axe WCAG 2.1 AA
make qa-lab             # laboratorio embebido offline (<60s, --network none, Zero-Footprint)
make qa-lab-live        # lab Compose aislado internal:true (QA_OFFLINE=1, PG17 RLS/WORM/KeyDB)
make publish-docker-dry # validación local dry-run multi-arch Docker Hub (cero push)
make down && make clean
```

---

## Mapa Oficial de los 10 Repositorios del Ecosistema QA-11X

| Rol | Repositorio | Propósito | Canal(es) de Distribución |
| :--- | :--- | :--- | :--- |
| **Plano de Control** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Orden global por olas (`ROADMAP`), contratos compartidos (`CONTRACTS`), changelog de suite y specs EARS cross-repo | Git (`DOCS_ONLY` gobernanza) |
| **Motor Central** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) *(local: `qa-testing-blueprints`)* | Blueprints Estándar QA-11X (`15` stacks), `13` skills modulares, `20` tools MCP canónicas y `14` comandos CLI | `npmjs` (`@sinfallas/mcp-qa-11x`) + MCP Registry |
| **Portal Público** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Portal oficial unificado de usuario final para toda la suite QA-11X (SSG bilingüe, `/ecosystem/`, `/benchmarks/`, `llms.txt`) | Cloudflare Pages (`https://qa-11x.tecnoconsultores.net/`) |
| **Laboratorio Ground-Truth** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Banco de pruebas multi-stack, ejecutor A/B opt-in (`benchmarks/agentic/`) y E2E encadenado de 9 repos (`E2E-01`/`E2E-02`) | Clone Git local + Docker Regla Cero |
| **Operaciones de Flota** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Verificador OCI local, certificador de contratos runtime y rotador atómico `@sha256:` (`33` imágenes) | Clone Git aparte + `.deb` (`Architecture: all`, `v0.3.0`) |
| **Adaptadores CI** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Plantillas CI solo-verificación para GitLab CI Components, Azure DevOps, Bitbucket y Forgejo/Gitea | Referencia Git/SHA-40 (GitHub directo + mirror GitLab) |
| **Cumplimiento** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Empaquetador determinista sin código fuente de evidencias NIST OSCAL 1.1.3, matriz de trazabilidad e in-toto/SLSA | Clone Git aparte + `.deb` (`Architecture: all`, `v0.3.0`) |
| **Hub de Gobernanza** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Portal self-hosted multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 (cero subida de código fuente) | Docker Compose + Docker Hub (`sinfallas/qa-11x-hub-{api,web}`) |
| **Estudio Visual** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | MCP App `SEP-1865` estrictamente solo-lectura en archivo único (`< 2 MiB`, `1` tool modelo) para Antigravity, VS Code y hosts MCP | `npmjs` (`@sinfallas/qa-11x-ui`) + MCP Registry |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | Validador estadístico `$0` offline (`pass^k`, IC bootstrap), registro versionado y generador de `dist/leaderboard.json` | Clone Git local + alimenta `qa-11x-website` |

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md), [`TESTING.es.md`](TESTING.es.md), [`ROADMAP.es.md`](ROADMAP.es.md) y [`CHANGELOG.es.md`](CHANGELOG.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Consulta [`LICENSE`](LICENSE) para más detalles.
