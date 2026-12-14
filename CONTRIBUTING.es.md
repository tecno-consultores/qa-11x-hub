<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contribuir a `qa-11x-hub`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](CONTRIBUTING.md) · **Español (Espejo 1:1)**

Gracias por contribuir a **`qa-11x-hub`** (`tecno-consultores/qa-11x-hub`), el portal autohospedado de gobernanza DevSecOps multi-repositorio y atestación criptográfica para el ecosistema QA-11X.

---

## 1. Invariantes del Repositorio y Directivas para Agentes IA

- **Cero Carga de Código Fuente y Endurecimiento Multi-Tenant:** Nunca ingieras ni almacenes fragmentos de código fuente (`SEC-06`). Preserva PostgreSQL 17 RLS (`NOSUPERUSER NOBYPASSRLS`, `FORCE ROW LEVEL SECURITY`, fijación de tenant `after_begin`, vistas `WITH (security_invoker = true)`), bitácora WORM inmutable con cadena de hashes, bóveda AES-256-GCM, RBAC en capa de servicio e `Idempotency-Key` atómica en KeyDB + PG17.
- **Paridad e Higiene Frontend:** Mantén Vue 3 + TypeScript estrictamente WCAG 2.1 AA en modos Oscuro y Claro, cero fuentes externas, cero `v-html` y cero componentes `.vue` huérfanos.
- **Agentes IA de Programación:** Los agentes autónomos deben seguir [AGENTS.md](AGENTS.md) y coordinar contratos compartidos de ingesta (`pr_verdict_attestation.json`, SARIF v2.1.0, `fleet.lock.json`) con `tecno-consultores/qa-11x-ecosystem`.

## 2. Cómo Proponer Cambios

1. **Especificación Antes del Código (SDD / EARS):** Las funcionalidades no triviales requieren una especificación EARS aprobada (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) antes de implementarse; los cambios cross-repo se coordinan con `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-evolución de Pruebas (`QA-TEST-SYNC-01`):** Actualiza pytest backend (`>= 95%` cobertura + integración real PG17/KeyDB), Vitest + Playwright/Axe E2E en frontend, escenarios Karate BDD y suites BATS junto con cada cambio de código o esquema.
3. **Paridad de Documentación Bilingüe:** Mantén sincronizados [README.es.md](README.es.md), [CHANGELOG.es.md](CHANGELOG.es.md), [ROADMAP.es.md](ROADMAP.es.md) y [TESTING.es.md](TESTING.es.md) con sus originales canónicos en inglés (`*.md`), sin enlaces rotos ni rutas absolutas de host (`SEC-06`).
4. **Soberanía Local (`QA-GIT-GATE-01`):** Usa Conventional Commits en inglés (`feat(backend): ...`, `fix(rls): ...`, `docs(hub): ...`). La CI debe permanecer estrictamente solo-verificación; nunca añadas flujos de auto-despliegue ni auto-push.

## 3. Validación Offline Obligatoria (Rule Zero)

Ejecuta todos los linters, migraciones, pruebas unitarias/integración, BDD y E2E dentro de Docker efímero no-root (`--rm --restart=no --cap-drop=ALL`, serializado `QA_MAX_CONCURRENT_CONTAINERS=1`), tal como se documenta en [TESTING.es.md](TESTING.es.md):

```bash
make qa-ci
make qa-all
make clean
```

## 4. Código de Conducta y Seguridad

- Todas las personas participantes deben cumplir nuestro [Código de Conducta](CODE_OF_CONDUCT.es.md).
- Reporta vulnerabilidades de forma privada siguiendo [SECURITY.es.md](SECURITY.es.md) en lugar de abrir issues públicos.
