# Deployment, Operations & Incident Response Guide — `apps/passkey-auth`

This guide covers building, deploying, backing up, rolling back, and operating `apps/passkey-auth` in production on a single HTTPS domain.

---

## 1. Mandatory Production Security Invariants

Before deploying, verify every one of these invariants:

1. **Production passkeys require HTTPS.** Browsers enforce Secure Contexts (`https://`) for WebAuthn/FIDO2 passkeys and `__Host-` cookies. `src/env.ts` refuses startup when `NODE_ENV=production` and `AUTH_ORIGIN` uses `http://` or a loopback hostname.
2. **`AUTH_ORIGIN` must exactly match the public origin.** Set `AUTH_ORIGIN=https://auth.example.com` with **no** trailing slash, path, query, or fragment. Every browser WebAuthn ceremony and state-changing CSRF/Origin check validates against this exact value (never against untrusted `Host` headers).
3. **`AUTH_RP_ID` must be the valid domain scope.** Set `AUTH_RP_ID` to the exact lowercase hostname (`auth.example.com`) or a valid registrable parent domain (`example.com`), never a protocol, port, or wildcard.
4. **Changing `AUTH_RP_ID` or `AUTH_ORIGIN` incorrectly breaks existing passkey credentials.** WebAuthn passkeys are cryptographically bound to the Relying Party ID. Renaming `AUTH_RP_ID` after users have registered credentials makes previously created passkeys invisible and unusable; changes outside emergency domain migrations must never occur without a recovery plan.
5. **Secrets must come from a production secret manager.** Inject `DATABASE_URL`, `RECOVERY_PEPPER`, and `AUDIT_HASH_KEY` at runtime via your secret manager (AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault, Azure Key Vault, or Swarm/Kubernetes external secrets). Never commit `.env` files or reuse secrets across keys (`RECOVERY_PEPPER !== AUDIT_HASH_KEY`).
6. **No private key or biometric data is stored by this application.** Device biometric/PIN verification remains strictly local to user hardware. PostgreSQL stores only public keys, sign counters, transport hints, backup/sync flags, keyed HMAC digests (`recovery_codes`), SHA-256 session digests (`opaque_sessions`), and sanitized metadata.

---

## 2. Single HTTPS Domain Architecture & Deployment

Recommended topology uses a TLS-terminating reverse proxy in front of the `passkey-auth` container and an internal-only PostgreSQL 17 database:

```text
Browser (HTTPS / WebAuthn)
   │ :443 TLS 1.3
   ▼
Reverse Proxy (Caddy / Nginx / ALB)  ───► sets X-Forwarded-For / X-Forwarded-Proto
   │ internal network HTTP :3000
   ▼
passkey-auth (Dockerfile, UID 1001, read-only rootfs, TRUSTED_PROXY_COUNT=1)
   │ private bridge network :5432
   ▼
PostgreSQL 17 (persistent volume, not exposed publicly)
```

### 2.1 Build & Run with Docker Compose (Production Example)

1. Point DNS (`A` / `AAAA`) for your single domain (for example `auth.example.com`) at the host running the TLS proxy on ports `80` and `443`.
2. Export secrets from your secret manager into the deployment runner's environment (never store them in `.env.example`):

   ```bash
   export AUTH_DOMAIN=auth.example.com
   export AUTH_ORIGIN=https://auth.example.com
   export AUTH_RP_ID=auth.example.com
   export AUTH_RP_NAME="Keyguard Passkey"
   export POSTGRES_USER=passkey_auth_prod
   export POSTGRES_PASSWORD="<from-secret-manager>"
   export POSTGRES_DB=passkey_auth
   export DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB}"
   export RECOVERY_PEPPER="<64-hex-chars-from-secret-manager>"
   export AUDIT_HASH_KEY="<distinct-64-hex-chars-from-secret-manager>"
   export TRUSTED_PROXY_COUNT=1
   ```

3. Build and launch the stack:

   ```bash
   cd apps/passkey-auth
   docker compose -f docker-compose.prod.yml build
   docker compose -f docker-compose.prod.yml up -d
   ```

4. Confirm liveness and schema readiness:

   ```bash
   curl -fsS https://auth.example.com/api/health
   curl -fsS https://auth.example.com/api/ready
   ```

### 2.2 Standalone Container Image Build (Without Compose)

```bash
cd apps/passkey-auth
docker build -t passkey-auth:v0.1.0 .
```

The container runs as non-root user `nextjs` (`UID 1001`), listens on `3000`, includes a native `/api/health` `HEALTHCHECK`, and executes `docker/entrypoint.sh` cleanly.

---

## 3. Non-Destructive PostgreSQL Migration Startup Procedure

Migrations run automatically on startup via [`docker/entrypoint.sh`](file:///c:/Users/chakr/Password_Policy_Compiler/ON_PROJECT/apps/passkey-auth/docker/entrypoint.sh) calling [`src/db/migrate.mjs`](file:///c:/Users/chakr/Password_Policy_Compiler/ON_PROJECT/apps/passkey-auth/src/db/migrate.mjs) (`pnpm db:migrate:prod`):

1. Validates `DATABASE_URL` before touching the database.
2. Acquires PostgreSQL session advisory lock `74281903` (`pg_advisory_lock`) so concurrent container startups serialize cleanly without duplicate migration execution.
3. Calls Drizzle's additive `migrate(db, { migrationsFolder: './drizzle' })`, which tracks applied checksums in `drizzle.__drizzle_migrations` and runs **only** unapplied SQL files.
4. **Never** invokes `drizzle-kit push --force`, `DROP TABLE`, or `TRUNCATE`; existing `users`, `webauthn_credentials`, `opaque_sessions`, `recovery_codes`, and `audit_events` rows remain completely intact across restarts and upgrades.
5. In multi-replica deployments where you prefer running migrations as a dedicated pre-deploy release job, execute `node src/db/migrate.mjs` once before rollout and set `RUN_MIGRATIONS=false` on web replicas.

---

## 4. PostgreSQL Backup & Restore Guidance

### 4.1 Backup Procedure (Before Releases & Automated Schedule)

1. Take an atomic logical backup using custom compressed format (and encrypt before storing off-site):

   ```bash
   docker compose -f docker-compose.prod.yml exec -T postgres \
     pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc -Z 9 \
     > "backup_passkey_auth_$(date -u +%Y%m%dT%H%M%SZ).dump"
   ```

2. Encrypt the artifact using KMS / `age` / `gpg` and upload to geographically isolated object storage with Object Lock / retention enabled.
3. For managed PostgreSQL (RDS, Cloud SQL, Neon, AlloyDB), enable continuous WAL archiving with Point-in-Time Recovery (PITR) and verify retention (`>= 30` days).

### 4.2 Restore Procedure & Verification

1. **Always restore into an isolated target database or new volume first** — never overwrite live production blindly before verifying dump integrity:

   ```bash
   pg_restore --clean --if-exists --no-owner --dbname="$TARGET_DATABASE_URL" backup_passkey_auth.dump
   ```

2. Run `DATABASE_URL="$TARGET_DATABASE_URL" pnpm db:check -- --live` and `pnpm db:migrate:prod` to verify all 7 schema tables, constraints, and migration journal match cleanly.
3. Verify `/api/health` and `/api/ready` return HTTP `200`, then test sign-in with an existing discoverable passkey against a staging host matching the target RP scope (or verify `webauthn_credentials` row counts).

---

## 5. Rollback Guidance

1. **Always pin immutable container image digests/tags** (e.g., `passkey-auth:v0.1.2@sha256:...`).
2. **Schema compatibility rule:** Ship database migrations using expand-and-contract (additive columns nullable first, non-breaking indexes `CONCURRENTLY`) so the `N-1` application image stays compatible if rolled back immediately.
3. **Application-only rollback:** Redeploy the prior container image (`docker compose -f docker-compose.prod.yml up -d` pointing to `v0.1.1` with `RUN_MIGRATIONS=false` if no schema rollback is needed) and confirm `200 OK` on `/api/health` and `/api/ready`.
4. **Schema rollback:** Never drop columns or run unverified down-SQL against live user tables. If a release introduced corrupting state, put the proxy in maintenance mode, restore the pre-release PostgreSQL backup / PITR snapshot, boot the prior pinned image, and audit all events around the rollback timestamp.

---

## 6. Release Checklist

- [ ] `pnpm format:check`, `pnpm typecheck`, `pnpm lint`, `pnpm test`, `pnpm db:check`, and `pnpm test:e2e` pass with zero failures.
- [ ] `pnpm audit --prod` and `pnpm audit` report `0` known vulnerabilities.
- [ ] `NODE_ENV=production`, `AUTH_ORIGIN=https://...`, `AUTH_RP_ID`, `DATABASE_URL`, `RECOVERY_PEPPER`, and distinct `AUDIT_HASH_KEY` verified in secret manager (no `.env` file committed).
- [ ] Pre-release PostgreSQL snapshot / `pg_dump` completed cleanly.
- [ ] Single HTTPS domain TLS certificate and proxy forwarding (`TRUSTED_PROXY_COUNT`) verified.
- [ ] Non-destructive migrations applied cleanly (`pnpm db:migrate:prod`).
- [ ] Post-deploy smoke test: `GET /api/health` (`200`), `GET /api/ready` (`200`), strict CSP header (`nonce` without `'unsafe-inline'` scripts), `Strict-Transport-Security` header present, passkey sign-in & logout tested.
- [ ] Scheduled `pnpm db:cleanup` maintenance job enabled to purge expired ceremonies and sessions.

---

## 7. Incident-Response Checklists

### 7.1 Suspicious Credential Enrollment or Counter Anomaly (`PASSKEY_ADDED` / `PASSKEY_COUNTER_ANOMALY`)

1. Inspect `audit_events` for the affected `user_id` (`PASSKEY_ADDED`, `STEP_UP_SUCCESS`, `LOGIN_SUCCESS`, `PASSKEY_COUNTER_ANOMALY`, `ip_hmac`, timestamps, `request_id`). Note: no raw biometric/private key data exists to leak.
2. Temporarily lock the user (`UPDATE users SET status = 'locked' WHERE id = $1`) if unauthorized enrollment is suspected; `resolveAuthenticatedSession` and login immediately reject non-active users.
3. Revoke all active sessions for the user (`UPDATE opaque_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`).
4. Revoke the unrecognized passkey row (`UPDATE webauthn_credentials SET revoked_at = NOW() WHERE id = $1`) and any unverified `webauthn_challenges`.
5. Require the legitimate user to re-verify out-of-band identity, unlock the account, sign in with a verified hardware passkey (or redeem an audited uncompromised recovery code after regenerating codes), and inspect remaining enrolled passkeys.

### 7.2 Stolen or Exposed One-Time Recovery Codes

1. **Do not invalidate via email links or SMS** — enforce hardware verification or lock until resolved.
2. If the user still holds an active passkey: instruct them to sign in, run fresh passkey step-up verification, regenerate recovery codes (`POST /api/recovery/codes/regenerate` atomically revokes every unused prior code), and click **Revoke all other sessions** (`POST /api/auth/logout-all`).
3. If an attacker already redeemed a stolen recovery code (`RECOVERY_REDEEMED` in `audit_events`): lock the account (`users.status = 'locked'`), revoke all sessions (`opaque_sessions.revoked_at = NOW()`), revoke the recovery-enrolled credential row created at the compromise timestamp, and revoke all unused `recovery_codes`.
4. If `RECOVERY_PEPPER` itself leaked: rotate `RECOVERY_PEPPER` in the secret manager, revoke all existing unused `recovery_codes`, and notify users to regenerate recovery codes on next passkey sign-in.

### 7.3 Session Compromise (`opaque_sessions` / Cookie Exposure)

1. **Single user compromise:** Revoke all active sessions (`UPDATE opaque_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`) and clear unused challenges (`DELETE FROM webauthn_challenges WHERE user_id = $1`). Note `GET /api/auth/session` and `/account` immediately fail closed (`401` / `/signin` redirect).
2. **Fleet-wide session incident or host breach:** Revoke all active sessions globally (`UPDATE opaque_sessions SET revoked_at = NOW() WHERE revoked_at IS NULL`), purge pending challenges, rotate `AUDIT_HASH_KEY`, inspect web proxy and `ORIGIN_FORBIDDEN` / `UNHANDLED_*` JSON logs by `requestId`, and patch/redeploy the immutable fixed image before resuming traffic.
