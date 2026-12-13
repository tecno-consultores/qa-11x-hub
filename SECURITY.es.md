<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Política de Seguridad (`qa-11x-hub`)

`qa-11x-hub` implementa por diseño las invariantes de seguridad **DISA ASD STIG V6R5**, **OWASP ASVS 5.0** y **QA-11X Enterprise**.

## Controles de Seguridad Principales

1. **Aislamiento Multi-Tenant PostgreSQL 17 RLS (`QA-PG17-RLS`):**
   - Las conexiones de aplicación utilizan exclusivamente `app_runtime_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
   - Todas las tablas multi-tenant exigen `ENABLE ROW LEVEL SECURITY` y `FORCE ROW LEVEL SECURITY` basadas en `current_setting('app.current_tenant_id', true)::uuid`.
   - El hook `after_begin` de SQLAlchemy fija automáticamente `set_config('app.current_tenant_id', :tid, true)` en cada transacción.
   - Las vistas de resumen ejecutivo se declaran con `WITH (security_invoker = true)`.
2. **Bitácora Inmutable WORM Encadenada (`SEC-14`):**
   - `audit_log_worm` bloquea todo intento de `UPDATE` o `DELETE` mediante triggers de base de datos (`BEFORE UPDATE OR DELETE`).
   - Los registros se serializan por tenant mediante `pg_advisory_xact_lock` y `BIGINT seq_num`, encadenados con SHA-256 `prev_hash` → `entry_hash` y verificables en `GET /api/v1/audit-log/verify-chain`.
3. **Bóveda Cifrada AES-256-GCM (`APSC-DV-002010..002040`, `002590`):**
   - Las claves HMAC por repositorio se cifran con AES-256-GCM usando `HUB_VAULT_KEY` desde variables de entorno (nunca hardcodeadas), AAD por tenant, versionado de claves para rotación y borrado seguro en memoria (`bytearray`).
4. **Cero Código Fuente y Anti-Fuga (`SEC-06`):**
   - La ingesta SARIF v2.1.0 rechaza archivos sobredimensionados, fragmentos de código embebido (`snippet`, `rendered`) y patrones de secretos/credenciales.
   - Los tokens Bearer se almacenan solo como hash SHA-256, se redactan en logs estructurados y viven únicamente en memoria del navegador (nunca en `localStorage`).
   - Las exportaciones CSV neutralizan prefijos de inyección de fórmulas (`=`, `+`, `-`, `@`, `\t`, `\r`).
5. **Runtime Endurecido y Cadena de Suministro:**
   - Todas las imágenes Docker están fijadas por digest multi-arch `@sha256:`, corren como no-root con `cap_drop: [ALL]` y `no-new-privileges:true`.
   - Nginx unprivileged impone cabeceras OWASP OSHP estrictas (`Content-Security-Policy` sin `unsafe-inline`, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`).
   - El flujo CI ejecuta únicamente pruebas (`permissions: contents: read`, `persist-credentials: false`, Actions fijadas por SHA-40).

## Reporte de Vulnerabilidades

Reporta cualquier hallazgo de seguridad en privado a `soporte@tecnoconsultores.net` indicando pasos de reproducción, componente afectado y severidad. No divulgues vulnerabilidades sin parche en issues públicos.
