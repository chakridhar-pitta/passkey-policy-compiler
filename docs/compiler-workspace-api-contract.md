# Protected Compiler Workspace API Contract

Base path: `/compiler/api` (served under the shared HTTPS origin, e.g., `https://app.example.com`).

## Common Headers & Security Invariants

### Request Requirements
- **Authentication:** Opaque `__Host-session` `HttpOnly` cookie on all protected endpoints (`/compiler/api/policies`, `/compiler/api/pipeline/*`, `/artifacts/*/export-link`, `/artifacts/*/download`, `/admin/diagnostics`).
- **CSRF & Origin Protection:** All `POST` endpoints validate `Origin` (or `Referer`) against `AUTH_ALLOWED_ORIGINS` / `AUTH_ORIGIN`, enforce `Sec-Fetch-Site` (`same-origin` / `same-site` / `none`), and require `Content-Type: application/json` when a JSON payload is required.
- **CORS:** Non-wildcard policy. Cross-origin requests from origins outside `AUTH_ALLOWED_ORIGINS` receive `403 CORS_ORIGIN_REJECTED` with no `Access-Control-Allow-Origin` header.
- **Correlation:** Callers may supply `X-Request-Id` (`^[A-Za-z0-9_-]{8,64}$`); otherwise the server assigns a UUIDv4 `X-Request-Id`.

### Common Response Headers
- `X-Request-Id`: Correlation UUID or validated caller ID.
- `Cache-Control: no-store, no-cache, must-revalidate, private`
- `Content-Security-Policy`: Strict nonce policy with `frame-ancestors 'none'` and `script-src 'self' 'nonce-...' 'strict-dynamic'`.
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`
- On `429 RATE_LIMITED`: `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`.

### Standard Error Envelope
All 4xx/5xx API errors return:
```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Safe human-readable message without secrets, paths, or stack traces.",
    "requestId": "uuid-correlation-id"
  }
}
```

---

## Endpoints

### 1. `GET /compiler/api/health`
- **Auth:** Unauthenticated (safe liveness/readiness check for reverse proxies and orchestrators).
- **Responses:**
  - `200 OK`: `{ "status": "ok", "service": "compiler-workspace", "checks": { "env": "ok", "database": "connected" }, "timestamp": "..." }`
  - `503 Service Unavailable`: `{ "status": "degraded", ... }`

---

### 2. `GET /compiler/api/policies`
- **Auth:** `requireAuthenticatedUser()` + `requireRole(['user', 'admin'])`.
- **Behavior:** Returns only policies owned by `auth.userId` and safe recent compiler audit events for that actor.
- **Responses:**
  - `200 OK`: `{ "policies": SavedPolicyRecord[], "auditEvents": SafeCompilerAuditRow[] }`
  - `401 UNAUTHENTICATED | SESSION_EXPIRED | SESSION_REVOKED | MALFORMED_COOKIE` (clears invalid cookie)
  - `403 FORBIDDEN | UNKNOWN_ROLE_DENIED`

---

### 3. `POST /compiler/api/pipeline/compile` *(Single Compile Path — legacy `/compiler/api/compile` retired)*
- **Auth:** `requireAuthenticatedUser()` + `requireRole(['user', 'admin'])` + same-origin CSRF check + `Content-Type: application/json`.
- **Rate Limit:** `20` requests per `900s` per `userId` (`action: "compiler_compile"`), max `2` concurrent compiles per user (`429 CONCURRENCY_LIMIT_EXCEEDED`).
- **DSL 2.0 Notes:** Bloom blocklist is always on; `strength minimum <tier>` replaces entropy bits; `forbid repeated N` replaces `ban_repeats` (`forbid_dictionary`, `min_entropy`, `ban_repeats`, and `require_*=false` are unsupported). See [PIPELINE_API.md](./PIPELINE_API.md) for the complete request and 8-stage response schema.
- **Request Body:**
```json
{
  "name": "Enterprise Policy",
  "dslSource": "minLength 14\nmaxLength 64\nrequire uppercase 1\nrequire digit 1"
}
```
- **Responses:**
  - `200 OK`: `{ "runId", "ok", "blockedAt"?, "hitlRequired", "policyId"?, "artifact"?: { "id", "cppSizeBytes", "sha256Hex" }, "stages", "telemetry", "durationsMs" }`
  - `400 VALIDATION_ERROR | INVALID_CONTENT_TYPE | MALFORMED_JSON` (records `SUSPICIOUS_INPUT_BLOCKED` audit event)
  - `401 UNAUTHENTICATED | SESSION_EXPIRED`
  - `403 CSRF_ORIGIN_REJECTED | CORS_ORIGIN_REJECTED | FORBIDDEN`
  - `429 RATE_LIMITED | CONCURRENCY_LIMIT_EXCEEDED`
  - `503 COMPILER_BINARY_UNAVAILABLE`

---

### 4. `POST /compiler/api/artifacts/:id/export-link`
- **Auth:** `requireAuthenticatedUser()` + `requireRole(['user', 'admin'])` + `requireRecentPasskeyVerification()` (`authTime` age <= `RECENT_PASSKEY_MAX_AGE_SECONDS`, default `300s`) + same-origin CSRF check.
- **Rate Limit:** `30` requests per `900s` per `userId` (`action: "artifact_export"`).
- **Ownership:** Verifies `artifact.ownerUserId === auth.userId`.
- **Responses:**
  - `200 OK`: `{ "downloadUrl": "/compiler/api/artifacts/<uuid>/download?expires=...&sig=...", "expiresAt": "<iso8601>" }` (TTL `120s`, HMAC-SHA256 signed).
  - `401 UNAUTHENTICATED`
  - `403 STEP_UP_REQUIRED` (step-up required at `/auth/account`) or `403 FORBIDDEN` (cross-owner blocked)
  - `404 ARTIFACT_NOT_FOUND`
  - `429 RATE_LIMITED`

---

### 5. `GET /compiler/api/artifacts/:id/download?expires=<epoch>&sig=<hmac>`
- **Auth:** `requireAuthenticatedUser()` + `requireRole(['user', 'admin'])` + `requireRecentPasskeyVerification()`.
- **Rate Limit:** Shares `"artifact_export"` quota (`30 / 900s`).
- **Behavior:** Verifies owner match + unexpired HMAC-SHA256 signature + filesystem containment (`COMPILER_STORAGE_DIR`) before streaming the `.cpp` artifact.
- **Responses:**
  - `200 OK`: `Content-Type: text/x-c++src; charset=utf-8`, `Content-Disposition: attachment; filename="validator-<prefix>.cpp"`, `X-Artifact-SHA256: <hex>`.
  - `401 UNAUTHENTICATED`
  - `403 STEP_UP_REQUIRED | FORBIDDEN` (expired/forged signature or cross-user attempt)
  - `404 ARTIFACT_NOT_FOUND`
  - `429 RATE_LIMITED`

---

### 6. `GET /compiler/api/admin/diagnostics`
- **Auth:** `requireAuthenticatedUser()` + `requireRole(['admin'])`.
- **Responses:**
  - `200 OK`: `{ "totalPolicies": number, "totalArtifacts": number, "blockedSecurityEvents": number, "recentEvents": SafeCompilerAuditRow[] }`
  - `401 UNAUTHENTICATED`
  - `403 FORBIDDEN` (records `ADMIN_ACCESS_DENIED` audit event)

---

### 7. `POST /compiler/api/logout`
- **Auth:** Same-origin CSRF check (`__Host-session` parsed if present; idempotent if absent).
- **Behavior:** Marks `opaque_sessions.revoked_at = NOW()` in PostgreSQL, clears `__Host-session` (`Max-Age=0`), records `COMPILER_SESSION_LOGOUT` audit event.
- **Responses:**
  - `200 OK`: `{ "ok": true }`
  - `403 CSRF_ORIGIN_REJECTED`
