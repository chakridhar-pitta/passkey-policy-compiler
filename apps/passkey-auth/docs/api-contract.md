# API Contract — `apps/passkey-auth`

> **Status:** Synchronized with Implemented Route Handlers  
> **Runtime:** Next.js App Router Route Handlers (`/api/**`) with strict TypeScript & Zod input/output validation.

---

## 1. Global Conventions & Security Guards

### 1.1 Transport, Origin & CSRF Enforcement

- **Production Transport:** `AUTH_ORIGIN` **must** use `https://`. Plaintext HTTP is rejected at startup when `NODE_ENV=production` (`http://localhost` / `http://127.0.0.1` allowed only in `development` / `test`).
- **Exact Origin Check:** All state-changing routes (`POST`, `PATCH`, `DELETE`) verify:
  1. `Content-Type` starts with `application/json` (for routes accepting a JSON body).
  2. If `Origin` header is present, `Origin === env.AUTH_ORIGIN` (or allowlisted `AUTH_ALLOWED_ORIGINS`), never derived from `Host`.
  3. `Sec-Fetch-Site` header, if present, is not `cross-site`.
- **Session Cookie (`SESSION_COOKIE_NAME`):**
  - `__Host-session=<opaque_token>; Path=/; HttpOnly; SameSite=Lax` (plus `Secure` when `NODE_ENV=production` or `AUTH_ORIGIN` is `https://`; cookie attributes omit `Domain`).
  - **No** `Authorization: Bearer <jwt>` or `localStorage` tokens are supported.

### 1.2 Standard Error Envelope

Every `4xx` / `5xx` JSON response conforms to:

```json
{
  "error": {
    "code": "STRING_ENUM_CODE",
    "message": "Human-readable safe error description",
    "requestId": "uuid-v4"
  }
}
```

### 1.3 Rate-Limit Response Headers

All rate-limited endpoints return:
- `X-RateLimit-Limit`: Max requests in window
- `X-RateLimit-Remaining`: Remaining requests
- `X-RateLimit-Reset`: Unix epoch seconds when window resets
- On `429 RATE_LIMITED`: `Retry-After: <seconds>`

---

## 2. Endpoint Summary

| Method | Path | Auth Required | Step-Up (`authTime <= 5m`) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | No | Config & DB ping probe |
| `GET` | `/api/ready` | Public | No | Config, DB ping & schema readiness probe |
| `POST` | `/api/auth/register/options` | Public | No | Accepts `{ email, displayName }` |
| `POST` | `/api/auth/register/verify` | Public | No | Creates user + passkey (`201`, no login cookie yet) |
| `POST` | `/api/auth/login/options` | Public | No | Discoverable or optional `{ email }` |
| `POST` | `/api/auth/login/verify` | Public | No | Verifies assertion & sets `__Host-session` |
| `GET` | `/api/auth/session` | Session | No | Validates & refreshes sliding session |
| `POST` | `/api/auth/step-up/options` | Session | No | Issues fresh user-verified assertion challenge |
| `POST` | `/api/auth/step-up/verify` | Session | No | Rotates session token & refreshes `authTime` |
| `POST` | `/api/auth/logout` | Session | No | Revokes current session & clears cookie |
| `POST` | `/api/auth/logout-all` | Session | **Yes** | Revokes all *other* active sessions |
| `GET` | `/api/credentials` | Session | No | Lists active passkeys |
| `POST` | `/api/credentials/register/options` | Session | **Yes** | Issues `add_credential` WebAuthn options |
| `POST` | `/api/credentials/register/verify` | Session | **Yes** | Verifies & attaches additional passkey |
| `PATCH` | `/api/credentials/:id` | Session | No | Updates credential friendly label |
| `DELETE` | `/api/credentials/:id` | Session | **Yes** | Revokes passkey (blocks last passkey unless recovery codes exist) |
| `GET` | `/api/recovery/codes/status` | Session | No | Returns counts/metadata only (never codes) |
| `POST` | `/api/recovery/codes/regenerate` | Session | **Yes** | Revokes old batch & returns 10 codes once (`201`) |
| `POST` | `/api/recovery/redeem/options` | Public | No | Verifies recovery code & issues enrollment challenge |
| `POST` | `/api/recovery/redeem/verify` | Public | No | Enrolls replacement passkey, revokes old sessions & signs in |
| `GET` | `/api/audit/events` | Session | No | Lists recent user audit events (`?limit=1..50`) |

---

## 3. Detailed Endpoint Contracts

### 3.1 Health & Readiness Probes

#### `GET /api/health`
Verifies server boot config (`AUTH_ORIGIN`, `AUTH_RP_ID`) and PostgreSQL connectivity (`SELECT 1`).
- **Response `200 OK`:**
  ```json
  {
    "status": "ok",
    "service": "passkey-auth",
    "rpId": "app.localtest.me",
    "checks": { "env": "ok", "database": "connected" },
    "timestamp": "2026-12-07T00:00:00.000Z"
  }
  ```
- **Response `503 Service Unavailable`:** `{ "status": "degraded", "service": "passkey-auth", "checks": { ... } }`

#### `GET /api/ready`
Verifies config, database connectivity, and required PostgreSQL schema tables.
- **Response `200 OK`:**
  ```json
  {
    "status": "ready",
    "service": "passkey-auth",
    "checks": { "env": "ok", "database": "connected", "schema": "ready" },
    "timestamp": "2026-12-07T00:00:00.000Z"
  }
  ```
- **Response `503 Service Unavailable`:** `{ "status": "not_ready", ... }`

---

### 3.2 Account Creation (Discoverable Passkey)

#### `POST /api/auth/register/options`
Generates WebAuthn registration options (`residentKey: "required"`, `userVerification: "required"`, `attestation: "none"`) and stores a pending `signup` challenge (`TTL = 120s`). Returns `200` without disclosing whether the email already exists.
- **Request Body (Zod):**
  - `email`: valid email (`3..254`, lowercased)
  - `displayName`: non-empty string (`1..64`)
- **Response `200 OK`:** `{ "challengeId": "uuid", "options": { "...PublicKeyCredentialCreationOptionsJSON..." } }`

#### `POST /api/auth/register/verify`
Atomically consumes the `signup` challenge, verifies attestation against `expectedOrigin = AUTH_ORIGIN` and `expectedRPID = AUTH_RP_ID`, creates the user + public passkey record, and records `ACCOUNT_CREATED` & `PASSKEY_REGISTERED`. **Does not create a login session cookie** (user signs in via `/api/auth/login/*`).
- **Request Body (Zod):** `{ "challengeId": "uuid", "response": RegistrationResponseJSON, "friendlyName"?: "1..64 chars" }`
- **Response `201 Created`:**
  ```json
  {
    "registered": true,
    "user": { "id": "uuid", "email": "alice@example.com", "displayName": "Alice" },
    "credential": { "id": "base64url-cred-id", "friendlyName": "Passkey", "deviceType": "multiDevice", "backedUp": true }
  }
  ```

---

### 3.3 Passwordless Sign-In & Step-Up

#### `POST /api/auth/login/options`
Generates WebAuthn authentication options (`rpId: AUTH_RP_ID`, `userVerification: "required"`). Optional `{ "email": "..." }`.
- **Response `200 OK`:** `{ "challengeId": "uuid", "options": { "...PublicKeyCredentialRequestOptionsJSON..." } }`

#### `POST /api/auth/login/verify`
Verifies assertion signature, origin, RP ID, UV flag, and monotonic `signCount`; creates an opaque session cookie (`Set-Cookie: __Host-session=...`) and returns `200 OK`:
```json
{
  "authenticated": true,
  "user": { "id": "uuid", "handle": "alice@example.com", "displayName": "Alice" },
  "session": { "id": "uuid", "authTime": "...", "expiresAt": "...", "absoluteExpiresAt": "..." }
}
```

#### `POST /api/auth/step-up/options` & `POST /api/auth/step-up/verify`
Re-verifies possession + user verification with one of the signed-in user's active passkeys, rotates the session token (`Set-Cookie: __Host-session=...`), and refreshes `authTime`.

---

### 3.4 Session Management

- `GET /api/auth/session` -> `200 { authenticated: true, user, session: { ..., stepUpValid } }` or `401 UNAUTHENTICATED`.
- `POST /api/auth/logout` -> `200 { ok: true }` (revokes current session, clears `__Host-session`).
- `POST /api/auth/logout-all` *(Step-up required)* -> `200 { ok: true, revokedCount }` (revokes all *other* active sessions).

---

### 3.5 Credential & Recovery Management (Authenticated)

- `GET /api/credentials` -> `200 { credentials: [...] }`
- `POST /api/credentials/register/options` *(Step-up)* -> `200 { challengeId, options }`
- `POST /api/credentials/register/verify` *(Step-up)* -> `201 { credential }`
- `PATCH /api/credentials/:id` -> `200 { credential }`
- `DELETE /api/credentials/:id` *(Step-up)* -> `200 { ok: true, remainingPasskeys }`
- `GET /api/recovery/codes/status` -> `200 { remainingCount, totalCount, batchVersion, lastGeneratedAt }`
- `POST /api/recovery/codes/regenerate` *(Step-up)* -> `201 { batchVersion, codes, remainingCount, generatedAt }`
- `POST /api/recovery/redeem/options` -> `200 { challengeId, options }`
- `POST /api/recovery/redeem/verify` -> `200 { user, credential, remainingRecoveryCodes, revokedSessionsCount, session }` (`Set-Cookie: __Host-session=...`)
- `GET /api/audit/events?limit=25` -> `200 { events: [...] }` (`limit` `1..50`)

---

## 4. Standard Error Code Catalog

| HTTP | Code | Meaning |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | Request body or query failed Zod validation. |
| `401` | `UNAUTHENTICATED` | Missing, expired, or revoked opaque session cookie. |
| `401` | `CHALLENGE_INVALID_OR_EXPIRED` | Challenge missing, already consumed, expired, or wrong ceremony type. |
| `401` | `WEBAUTHN_VERIFICATION_FAILED` | Signature, origin, RP ID, or UV verification failed. |
| `401` | `CREDENTIAL_COUNTER_ANOMALY` | Non-zero `signCount` failed monotonic increase check. |
| `401` | `RECOVERY_INVALID` | Recovery handle or code invalid (anti-enumeration uniform error). |
| `403` | `ORIGIN_FORBIDDEN` | `Origin` or `Sec-Fetch-Site` check failed CSRF validation. |
| `403` | `STEP_UP_REQUIRED` | Session `authTime` older than step-up window; fresh passkey assertion required. |
| `404` | `CREDENTIAL_NOT_FOUND` | Credential ID does not belong to current user or already revoked. |
| `409` | `HANDLE_TAKEN` | Account handle already registered. |
| `409` | `CREDENTIAL_ALREADY_REGISTERED` | Passkey credential ID already exists. |
| `409` | `LAST_CREDENTIAL_PROTECTED` | Cannot delete the last active passkey on an account without valid backup recovery codes. |
| `429` | `RATE_LIMITED` | Sliding-window or backoff limit exceeded (see `Retry-After`). |
