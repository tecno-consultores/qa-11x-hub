<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Security Policy (`qa-11x-hub`)

`qa-11x-hub` implements **DISA ASD STIG V6R5**, **OWASP ASVS 5.0**, and **QA-11X Enterprise** security invariants by design.

## Core Security Controls

1. **Multi-Tenant PostgreSQL 17 RLS (`QA-PG17-RLS`):**
   - Runtime database connections exclusively use `app_runtime_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
   - All multi-tenant tables enforce both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` bound to `current_setting('app.current_tenant_id', true)::uuid`.
   - SQLAlchemy `after_begin` automatically re-applies `set_config('app.current_tenant_id', :tid, true)` on every transaction.
   - Executive summary views use `WITH (security_invoker = true)`.
2. **WORM Hash-Chained Audit Ledger (`SEC-14`):**
   - `audit_log_worm` rejects all `UPDATE` and `DELETE` attempts via database triggers (`BEFORE UPDATE OR DELETE`).
   - Entries are serialized per tenant via `pg_advisory_xact_lock` and `BIGINT seq_num`, chained via SHA-256 `prev_hash` → `entry_hash`, and verifiable via `GET /api/v1/audit-log/verify-chain`.
3. **AES-256-GCM Secret Vault (`APSC-DV-002010..002040`, `002590`):**
   - Per-repository HMAC verification keys are encrypted with AES-256-GCM using `HUB_VAULT_KEY` from environment variables (never hardcoded), tenant AAD binding, versioned key IDs for rotation, and `bytearray` memory zeroization on exit.
4. **Zero Source-Code Upload & Anti-Leakage (`SEC-06`):**
   - SARIF v2.1.0 ingestion rejects oversized payloads, embedded code snippets (`snippet`, `rendered`), and secret/credential patterns.
   - Bearer API tokens are stored solely as SHA-256 digests, redacted from structured logs, and kept only in browser memory (never persisted in `localStorage`).
   - CSV compliance exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
5. **Hardened Runtime & Supply Chain:**
   - All Docker images are pinned by multi-arch `@sha256:` digests, run non-root with `cap_drop: [ALL]` and `no-new-privileges:true`.
   - Nginx unprivileged enforces strict OWASP OSHP headers (`Content-Security-Policy` without `unsafe-inline`, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`).
   - CI workflows run test suites only (`permissions: contents: read`, `persist-credentials: false`, SHA-40 pinned Actions).

## Reporting a Vulnerability

Please report security issues privately to `soporte@tecnoconsultores.net` with reproduction details, impacted component, and severity assessment. Do not disclose unpatched vulnerabilities in public issues.
