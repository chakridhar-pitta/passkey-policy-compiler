# Protected Compiler Workspace Incident Response Runbook

## 1. Alerting & Triage Signals

Monitor structured JSON logs (`stdout`) and PostgreSQL `compiler_audit_events` correlated via `X-Request-Id`:

| Signal / Event Type | Log / Audit Indicator | Immediate Meaning |
|---|---|---|
| Repeated `SESSION_EXPIRED_OR_REJECTED` or `MALFORMED_COOKIE` | `compiler.api.auth_rejected` / `MALFORMED_COOKIE` | Cookie replay, expired token reuse, or active cookie tampering probe |
| `CSRF_ORIGIN_BLOCKED` / `CORS_ORIGIN_REJECTED` | `compiler.api.csrf_blocked` / `compiler.cors.request_blocked` | Cross-origin spoofing or browser extension interference targeting `/compiler/api/*` |
| `ARTIFACT_EXPORT_DENIED` / `ARTIFACT_DOWNLOAD_DENIED` | `CROSS_USER_ACCESS_BLOCKED` or `INVALID_OR_EXPIRED_DOWNLOAD_TOKEN` | Potential IDOR probing or brute-forcing/replaying HMAC download signatures |
| `ADMIN_ACCESS_DENIED` / `WORKSPACE_ACCESS_DENIED` | `INSUFFICIENT_ROLE` | Standard user or compromised account probing `/compiler/admin` or `/compiler/api/admin/diagnostics` |
| `RATE_LIMIT_TRIGGERED` / `SUSPICIOUS_INPUT_BLOCKED` | `COMPILE_RATE_LIMIT_EXCEEDED` / `DSL_PARSE_ERROR` | Resource exhaustion attempt or automated fuzzing against Policy DSL parser |

---

## 2. Playbook A: Suspected Compromised Session (`__Host-session`)

**Triggers:** Unusual IP/timing reported by user, repeated `CROSS_USER_ACCESS_BLOCKED` or `RATE_LIMIT_TRIGGERED` from a single `actor_user_id`, or device theft report.

1. **Contain Immediately:**
   - Direct user (if available) to `Sign out everywhere` in `/auth/account`, OR execute in PostgreSQL for targeted containment:
     ```sql
     UPDATE opaque_sessions
     SET revoked_at = NOW()
     WHERE user_id = '<target-user-uuid>' AND revoked_at IS NULL;
     ```
   - To force step-down on a suspect account pending investigation:
     ```sql
     UPDATE users SET status = 'locked', updated_at = NOW() WHERE id = '<target-user-uuid>';
     ```
2. **Preserve Forensic Evidence (Redacted Only):**
   - Query `compiler_audit_events` for the window (`WHERE actor_user_id = '<target-user-uuid>' ORDER BY created_at DESC`) and collect matching JSON log records by `requestId`.
   - Do **not** reconstruct or extract raw session cookies or passkey public/private material.
3. **Verify Recent Artifact Exports:**
   - Check `ARTIFACT_EXPORT_LINK_ISSUED` and `ARTIFACT_DOWNLOADED` events for the user within the incident window to identify which compiled validators left the perimeter.
4. **Recover:**
   - Require the legitimate user to remove lost/untrusted passkeys or re-enroll a clean passkey via `/auth/account` before unlocking (`status = 'active'`).

---

## 3. Playbook B: Unauthorized Artifact Access or Export Secret Exposure

**Triggers:** Evidence of `ARTIFACT_DOWNLOAD_DENIED` spikes, leakage/suspected leakage of `ARTIFACT_SIGNING_SECRET`, or filesystem unauthorized access inside `COMPILER_STORAGE_DIR`.

1. **Invalidate All Outstanding Download Links Instantly:**
   - Rotate `ARTIFACT_SIGNING_SECRET` in the secret manager with a fresh CSPRNG `>= 32`-char secret and roll pods/containers. Existing HMAC-signed URLs immediately fail signature verification (`403 FORBIDDEN`).
2. **Audit Ownership & Storage Integrity:**
   - Check `compiler_audit_events` where `event_type IN ('ARTIFACT_EXPORT_DENIED', 'ARTIFACT_DOWNLOAD_DENIED', 'ARTIFACT_DOWNLOADED')`.
   - Compare SHA-256 checksums stored in `compiler_artifacts.sha256_hex` against files inside `COMPILER_STORAGE_DIR/<ownerUserId>/<artifactId>.cpp`.
3. **Revoke Active Sessions if Host Compromise Suspected:**
   - Revoke all active `opaque_sessions` if host environment variables or disk files could have been exfiltrated.
4. **Execute Post-Incident Cleanup:**
   - Run `pnpm db:cleanup` / `node src/db/cleanup.mjs` after evidence snapshot if temporary staging artifacts or stale expired downloads remain.

---

## 4. Playbook C: Abuse of Compiler API / Privilege Escalation Probe

**Triggers:** Sustained `429 RATE_LIMITED`, `400 SUSPICIOUS_INPUT_BLOCKED`, or `403 ADMIN_ACCESS_DENIED` alerts.

1. **Inspect Correlation Trace:** Gather `requestId` values from structured `compiler.compile.rate_limited` and `compiler.compile.dsl_rejected` logs.
2. **Verify Containment:**
   - Confirm no un-sandboxed native subprocess execution occurred (`POST /compiler/api/pipeline/compile` executes strictly through allowlisted fixed `COMPILER_BIN_PATH` via `execFile(..., { shell: false })` inside bounded `compiler-stage-*` temp dirs).
   - Confirm edge WAF / proxy rate limiting blocks abusive source IPs upstream of Node.js workers.
3. **Review Role Assignments:**
   ```sql
   SELECT u.id, u.status, r.role, r.updated_at
   FROM users u
   LEFT JOIN compiler_user_roles r ON u.id = r.user_id
   WHERE r.role = 'admin';
   ```
   Revoke any unauthorized admin grants (`UPDATE compiler_user_roles SET role = 'user' WHERE user_id = '<uuid>';`) and revoke that user's sessions immediately.

---

## 5. Escalation & Post-Incident Checklist

- [ ] Active threat contained (sessions revoked / secrets rotated / edge blocked)
- [ ] All recovery actions logged with operator and timestamp
- [ ] Redacted timeline assembled exclusively via `requestId` + `compiler_audit_events` + `audit_events`
- [ ] Retention / cleanup verified (`node src/db/cleanup.mjs --dry-run`)
- [ ] Test & smoke verification suite executed cleanly post-remediation
