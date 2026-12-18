<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `sinfallas/qa-11x-hub-web` — Hardened Vue 3 + Nginx Unprivileged Image

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

## Overview

Multi-arch (`linux/amd64`, `linux/arm64`) static frontend image for `qa-11x-hub`. Compiles the Vue 3 + TypeScript dashboard in `sinfallas/base-node-ionic:26@sha256:...` with `pnpm install --frozen-lockfile` and serves only static assets via `nginxinc/nginx-unprivileged:1.27-alpine@sha256:...`.

## Security & Runtime Invariants

- **Non-Root Read-Only Runtime:** Runs strictly as `USER 101` on port `8080`, compatible with `read_only: true` and `tmpfs` mounts (`/tmp`, `/var/cache/nginx`, `/var/run`) in `docker-compose.prod.yml`.
- **OWASP OSHP & Reverse Proxy Hardening:** Enforces strict CSP, HSTS, `X-Frame-Options: DENY`, `client_max_body_size 3m`, blocks public `/metrics` (`404`), and forwards real client IPs (`X-Forwarded-For`, `X-Real-IP`) to `hub-api`.
- **Zero XSS & WCAG 2.1 AA:** `0` `v-html` usages, zero external CDN/font dependencies, pure-SVG trend charts, and dark/light WCAG 2.1 AA parity verified down to `360px` viewports.

## Local Build & Verification (Rule Zero)

```bash
# Run offline lint, Vitest unit suite, and Playwright + Axe E2E (from repo root)
make qa-lint-frontend qa-unit-frontend qa-e2e

# Local multi-arch dry-run validation (QA-GIT-GATE-01: zero auto-push)
./scripts/publicar-docker-hub.sh --dry-run
```
