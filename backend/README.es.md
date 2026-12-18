<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `sinfallas/qa-11x-hub-api` — Imagen del Plano de Control FastAPI Multi-Tenant

> 🌐 **Idioma:** [🇬🇧 Read in English](README.md) · **Español (Espejo)**

## Descripción General

Runtime FastAPI multi-arquitectura (`linux/amd64`, `linux/arm64`) endurecido para `qa-11x-hub`. Construido desde `sinfallas/base-python-uv:3.15@sha256:...` fijado por digest con instalación bloqueada `--require-hashes --only-binary :all:` y cero herramientas de compilación en la etapa final.

## Invariantes de Seguridad y Ejecución

- **Usuario No-Root:** Ejecuta estrictamente como `USER 10001:10001` (`HOME=/tmp`, `PYTHONDONTWRITEBYTECODE=1`).
- **Aislamiento de IP tras Reverse Proxy:** Inicia `uvicorn` con `--proxy-headers --forwarded-allow-ips "${HUB_FORWARDED_ALLOW_IPS:-172.16.0.0/12,10.0.0.0/8,127.0.0.1}"` para que el rate limiting en KeyDB (`429`) aplique sobre la IP real del cliente sin confiar en cabeceras arbitrarias de internet.
- **Cero Almacenamiento de Código Fuente (`SEC-06`):** Rechaza snippets SARIF y llaves privadas (`HTTP 422`), aplica PG17 `FORCE ROW LEVEL SECURITY` (`NOSUPERUSER NOBYPASSRLS`), bitácora WORM encadenada por SHA-256 y verificación Cosign offline fail-closed cuando el repositorio registra `cosign_public_key_pem`.
- **Healthcheck:** Sonda HTTP integrada contra `http://127.0.0.1:8000/health`.

## Construcción y Verificación Local (Regla Cero)

```bash
# Ejecutar suites offline de lint, unitarias, migraciones y mutación (desde la raíz)
make qa-lint-backend qa-unit-backend qa-mutation qa-integration

# Validación multi-arch en modo simulación (QA-GIT-GATE-01: cero auto-push)
./scripts/publicar-docker-hub.sh --dry-run
```
