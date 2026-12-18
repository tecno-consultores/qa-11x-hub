<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `sinfallas/qa-11x-hub-web` — Imagen Endurecida Vue 3 + Nginx Sin Privilegios

> 🌐 **Idioma:** [🇬🇧 Read in English](README.md) · **Español (Espejo)**

## Descripción General

Imagen frontend estática multi-arquitectura (`linux/amd64`, `linux/arm64`) para `qa-11x-hub`. Compila el panel Vue 3 + TypeScript en `sinfallas/base-node-ionic:26@sha256:...` con `pnpm install --frozen-lockfile` y sirve exclusivamente activos estáticos con `nginxinc/nginx-unprivileged:1.27-alpine@sha256:...`.

## Invariantes de Seguridad y Ejecución

- **Runtime No-Root de Solo Lectura:** Ejecuta estrictamente como `USER 101` en el puerto `8080`, compatible con `read_only: true` y montajes `tmpfs` (`/tmp`, `/var/cache/nginx`, `/var/run`) en `docker-compose.prod.yml`.
- **Endurecimiento OWASP OSHP y Reverse Proxy:** Aplica CSP estricto, HSTS, `X-Frame-Options: DENY`, `client_max_body_size 3m`, bloquea `/metrics` público (`404`) y reenvía la IP real del cliente (`X-Forwarded-For`, `X-Real-IP`) a `hub-api`.
- **Cero XSS y WCAG 2.1 AA:** `0` usos de `v-html`, cero dependencias CDN/fuentes externas, gráficas SVG puras y paridad WCAG 2.1 AA en modo oscuro/claro verificada hasta `360px`.

## Construcción y Verificación Local (Regla Cero)

```bash
# Ejecutar suites offline de lint, Vitest y Playwright + Axe E2E (desde la raíz)
make qa-lint-frontend qa-unit-frontend qa-e2e

# Validación multi-arch en modo simulación (QA-GIT-GATE-01: cero auto-push)
./scripts/publicar-docker-hub.sh --dry-run
```
