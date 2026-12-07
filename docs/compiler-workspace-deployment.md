# Protected Compiler Workspace Deployment Guide

## 1. Single HTTPS Origin Topology

Both `apps/passkey-auth` (`/auth/*`, WebAuthn API) and `apps/compiler-workspace` (`/compiler/*`, compiler portal & API) MUST be published behind a TLS-terminating reverse proxy under **one exact HTTPS origin** (for example `https://app.example.com`):

- `/auth/*` and `/api/auth/*` -> `passkey-auth` container (port `3000`)
- `/compiler` and `/compiler/*` -> `compiler-workspace` container (port `3001`)
- Both services connect to the same PostgreSQL 17 instance/database over private TLS or private VPC networking.
- Because both apps share the same public origin and `__Host-session` cookie (`Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, no `Domain` attribute), `compiler-workspace` validates sessions in PostgreSQL without any cross-site token exchange or WebAuthn duplication.

---

## 2. TLS, HTTPS, and HSTS Production Requirements

1. **TLS Termination Required:** Production passkeys (`WebAuthn`) and `__Host-session` cookies with `Secure` require HTTPS. `compilerEnvSchema` refuses startup in `NODE_ENV=production` if `AUTH_ORIGIN` does not use `https://` or points to loopback (`localhost`, `127.0.0.1`).
2. **HSTS Guidance:**
   - The application emits `Strict-Transport-Security: max-age=31536000; includeSubDomains` automatically when `NODE_ENV === 'production'` and `AUTH_ORIGIN` starts with `https://`.
   - At the edge reverse proxy (Nginx, Caddy, Envoy, ALB), also enforce HTTP `80` -> HTTPS `443` `301`/`308` permanent redirects and configure HSTS headers consistently; only add `; preload` after verifying all subdomains support HTTPS.
3. **Host & Proxy Header Forwarding:** Forward `Host`, `X-Forwarded-Proto=https`, and `X-Forwarded-Host=<exact-public-host>` reliably from the trusted reverse proxy only (strip client-spoofed `X-Forwarded-*` headers at the edge).

---

## 3. Environment Configuration & Secret Management

Inject all runtime secrets from a production secret manager (Vault, AWS Secrets Manager, GCP Secret Manager); never commit `.env` files to Git:

| Variable | Requirement | Purpose |
|---|---|---|
| `NODE_ENV` | `production` | Enables `__Host-session` `Secure`, HSTS, strict secret validation |
| `AUTH_ORIGIN` | `https://app.example.com` (no trailing slash/path) | Canonical public origin (`rpOrigin`) |
| `AUTH_ALLOWED_ORIGINS` | `https://app.example.com` (comma-separated explicit origins) | Exact allowlist for CSRF & non-wildcard CORS |
| `DATABASE_URL` | `postgresql://...` (non-empty secret credentials) | Shared PostgreSQL connection string |
| `ARTIFACT_SIGNING_SECRET` | CSPRNG >= 32 chars (distinct from `AUDIT_HASH_KEY`) | HMAC-SHA256 timed download token signing |
| `AUDIT_HASH_KEY` | CSPRNG >= 32 chars (distinct from `ARTIFACT_SIGNING_SECRET`) | Audit / log pseudonymization key |
| `COMPILER_STORAGE_DIR` | `/var/lib/compiler-artifacts` | Persistent volume outside web root (`0700`) |
| `SESSION_IDLE_TTL_SECONDS` | `900` (15m default, range 60–86400) | Idle sliding session expiration |
| `SESSION_ABSOLUTE_TTL_SECONDS` | `28800` (8h default, >= idle TTL) | Hard upper lifetime for any session |
| `RECENT_PASSKEY_MAX_AGE_SECONDS` | `300` (5m default, range 60–1800) | Fresh WebAuthn verification window for C++ exports |

---

## 4. Database Schema, Migrations & Retention Cleanup

1. **Apply `apps/passkey-auth` migrations first** (creates `users`, `webauthn_credentials`, `opaque_sessions`, `recovery_codes`, `audit_events`, etc.).
2. **Initialize/verify `apps/compiler-workspace` tables** (`compiler_user_roles`, `compiler_policies`, `compiler_artifacts`, `compiler_audit_events`, `compiler_rate_limit_events`):
   - Executed idempotently via `initPostgresExecutor()` on app startup / readiness or an explicit pre-start job without dropping existing data.
3. **Schedule Periodic Retention Cleanup (`db:cleanup`):**
   - Run `node src/db/cleanup.mjs` (or `pnpm db:cleanup`) on a scheduled cron / Kubernetes CronJob (recommended hourly or daily) to purge:
     - Expired `compiler_rate_limit_events` rows,
     - Temp staging directories (`compiler-stage-*` older than `COMPILER_TEMP_MAX_AGE_MINUTES`, default 60m),
     - Expired C++ artifact files on disk and DB rows (`COMPILER_ARTIFACT_RETENTION_DAYS`, default 30d),
     - Expired policy rows (`COMPILER_POLICY_RETENTION_DAYS`, default 90d),
     - Records a redacted `COMPILER_CLEANUP_COMPLETED` event to `compiler_audit_events`.
   - Use `--dry-run` before changing retention windows in production.

---

## 5. Multi-Stage Docker Build & Container Hardening

Build from the **repository root** so `@passkey-auth/auth-session` (`packages/auth-session`) is included:

```bash
docker build -f apps/compiler-workspace/Dockerfile -t passkey-compiler-workspace:latest .
```

Key container security controls in `apps/compiler-workspace/Dockerfile`:
- Runs as non-root user `nextjs` (UID `1001`, GID `1001`) on minimal `node:24-alpine`.
- Uses Next.js `output: 'standalone'` and copies only `.next/standalone`, `.next/static`, and `src/db`.
- Declares container `HEALTHCHECK` polling `GET /compiler/api/health`.
- Mount a dedicated persistent encrypted volume at `/var/lib/compiler-artifacts` with restrictive permissions (`0700` owned by `1001:1001`).

---

## 6. Rollback Procedure

Because schema additions in `COMPILER_WORKSPACE_DDL` (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`) are backward-compatible and additive:
1. Keep PostgreSQL automated PITR/daily snapshots verified before any release.
2. **Application Rollback:** Switch reverse-proxy / orchestrator deployment tag back to the previous immutable image digest (`passkey-compiler-workspace:<prev-digest>`). Wait for `GET /compiler/api/health` -> `200`.
3. **Emergency Session Invalidation on Rollback:** If a release caused anomalous sessions or key exposure, rotate `ARTIFACT_SIGNING_SECRET` immediately (invalidates all outstanding export URLs) and execute `UPDATE opaque_sessions SET revoked_at = NOW() WHERE revoked_at IS NULL;` so users re-authenticate cleanly with passkeys.
4. Never delete `users`, `webauthn_credentials`, or `opaque_sessions` during application rollback.
