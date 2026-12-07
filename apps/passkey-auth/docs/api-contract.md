# API Contract — `apps/passkey-auth`

> **Status:** Technical Design Only  
> **Runtime:** Next.js App Router Route Handlers (`/api/**`) with strict TypeScript & Zod input/output validation.

---

## 1. Global Conventions & Security Guards

### 1.1 Transport, Origin & CSRF Enforcement

- **Production Transport:** `AUTH_ORIGIN` **must** use `https://`. Plaintext HTTP is rejected at startup when `NODE_ENV=production` (`http://localhost` / `http://127.0.0.1` allowed only in `development` / `test`).
- **Exact Origin Check:** All state-changing routes (`POST`, `PATCH`, `DELETE`) verify:
  1. `Content-Type` starts with `application/json` (for routes accepting a JSON body).
  2. If `Origin` header is present, `Origin === env.AUTH_ORIGIN` exactly (never derived from `Host`).
  3. `Sec-Fetch-Site` header, if present, is not `cross-site`.
- **Session Cookie:**
  - Production: `__Host-passkey_session=<opaque_token>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`
  - Dev/Test HTTP: `passkey_session=<opaque_token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`
  - **No** `Authorization: Bearer <jwt>` or `localStorage` tokens are supported.

### 1.2 Standard Error Envelope

Every `4xx` / `5xx` JSON response conforms to:

```json
{
  "error": {
    "code": "STRING_ENUM_CODE",
    "message": "Human-readable safe error description",
    "requestId": "uuid-v4",
    "details": {}
  }
}
```

- `details` is omitted in production for internal errors and includes Zod field issues only for `400 VALIDATION_ERROR`.

### 1.3 Rate-Limit Response Headers

All rate-limited endpoints return:
- `X-RateLimit-Limit`: Max requests in window
- `X-RateLimit-Remaining`: Remaining requests
- `X-RateLimit-Reset`: Unix epoch seconds when window resets
- On `429 RATE_LIMITED`: `Retry-After: <seconds>`

---

## 2. Endpoint Summary & Rate Limits

| Method | Path | Auth Required | Step-Up (`auth_time <= 5m`) | Rate Limit Policy |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | No | 60 / min / IP |
| `POST` | `/api/auth/register/options` | Public | No | 10 / 15 min / IP, 5 / 15 min / handle |
| `POST` | `/api/auth/register/verify` | Public | No | 10 / 15 min / IP |
| `POST` | `/api/auth/login/options` | Public | No | 30 / 15 min / IP |
| `POST` | `/api/auth/login/verify` | Public | No | 20 / 15 min / IP |
| `GET` | `/api/auth/session` | Session | No | 120 / min / session |
| `POST` | `/api/auth/logout` | Session | No | 30 / min / session |
| `POST` | `/api/auth/logout-all` | Session | No | 10 / 15 min / user |
| `GET` | `/api/credentials` | Session | No | 60 / min / user |
| `POST` | `/api/credentials/register/options` | Session | **Yes** | 10 / 15 min / user |
| `POST` | `/api/credentials/register/verify` | Session | **Yes** | 10 / 15 min / user |
| `PATCH` | `/api/credentials/:credentialId` | Session | No | 20 / 15 min / user |
| `DELETE` | `/api/credentials/:credentialId` | Session | **Yes** | 10 / 15 min / user |
| `GET` | `/api/recovery/codes/status` | Session | No | 30 / min / user |
| `POST` | `/api/recovery/codes/regenerate` | Session | **Yes** | 3 / hour / user |
| `POST` | `/api/recovery/redeem/options` | Public | No | 5 / 15 min / IP, 5 / hour / handle |
| `POST` | `/api/recovery/redeem/verify` | Public | No | 5 / 15 min / IP |
| `GET` | `/api/audit/events` | Session | No | 60 / min / user |

---

## 3. Detailed Endpoint Contracts

### 3.1 Health Check

#### `GET /api/health`
Verifies server boot config (`AUTH_ORIGIN`, `AUTH_RP_ID`) and PostgreSQL connectivity (`SELECT 1`).
- **Response `200 OK`:**
```json
{ "status": "ok", "db": "connected", "rpId": "auth.example.com" }
```
- **Response `503 Service Unavailable`:** `{ "status": "degraded", "db": "unavailable" }`

---

### 3.2 Account Creation (Discoverable Passkey)

#### `POST /api/auth/register/options`
Generates WebAuthn registration options (`residentKey: "required"`, `userVerification: "required"`, `attestation: "none"`) and stores a pending `signup` challenge (`TTL = 120s`). Does **not** create the `users` row yet.

- **Request Body (Zod):**
  - `handle`: `z.string().trim().min(3).max(32).regex(/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/)` (lowercased)
  - `displayName`: `z.string().trim().min(1).max(64)`
  - `nickname`: `z.string().trim().min(1).max(64).optional()` (optional label for initial passkey)
- **Response `200 OK`:**
  ```json
  {
    "challengeId": "uuid",
    "options": { "...PublicKeyCredentialCreationOptionsJSON..." }
  }
  ```
- **Errors:** `400 VALIDATION_ERROR`, `409 HANDLE_TAKEN`, `429 RATE_LIMITED`.

#### `POST /api/auth/register/verify`
Atomically consumes the `signup` challenge, verifies attestation against `expectedOrigin = AUTH_ORIGIN` and `expectedRPID = AUTH_RP_ID` (`requireUserVerification: true`), creates the user + passkey + 10 hashed recovery codes + initial opaque session, and writes `ACCOUNT_CREATED` & `RECOVERY_CODES_GENERATED` audit events.

- **Request Body (Zod):**
  - `challengeId`: `z.string().uuid()`
  - `response`: Validated `RegistrationResponseJSON` structure (non-empty `id`, `rawId`, `response.clientDataJSON`, `response.attestationObject`, `type: "public-key"`)
  - `nickname`: `z.string().trim().min(1).max(64).optional()`
- **Response `201 Created`** (`Set-Cookie: __Host-passkey_session=...`):
  ```json
  {
    "user": {
      "id": "uuid",
      "handle": "alice",
      "displayName": "Alice"
    },
    "credential": {
      "id": "base64url-cred-id",
      "nickname": "MacBook Touch ID",
      "deviceType": "multiDevice",
      "backedUp": true
    },
    "recoveryCodes": [
      "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX",
      "..."
    ]
  }
  ```
- **Note:** `recoveryCodes` (10 single-use 128-bit codes) are returned **exactly once** here.
- **Errors:** `400 VALIDATION_ERROR`, `401 CHALLENGE_INVALID_OR_EXPIRED`, `401 WEBAUTHN_VERIFICATION_FAILED`, `409 HANDLE_TAKEN` / `409 CREDENTIAL_ALREADY_REGISTERED`.

---

### 3.3 Passwordless Sign-In

#### `POST /api/auth/login/options`
Generates WebAuthn authentication options (`rpId: AUTH_RP_ID`, `userVerification: "required"`). Supports both:
- **Discoverable / Conditional UI flow** (`handle` omitted -> `allowCredentials: []`)
- **Handle-assisted flow** (`handle` provided -> `allowCredentials` populated if active; otherwise returns dummy-safe or uniform flow with rate limiting)
- **Step-up flow** (`mode: "step_up"` when authenticated -> scopes challenge to current session's `user_id` with `ceremony_type: "step_up"`)

- **Request Body (Zod):**
  - `handle`: `z.string().trim().min(3).max(32).optional()`
  - `mode`: `z.enum(["login", "step_up"]).default("login")`
- **Response `200 OK`:**
  ```json
  {
    "challengeId": "uuid",
    "options": { "...PublicKeyCredentialRequestOptionsJSON..." }
  }
  ```

#### `POST /api/auth/login/verify`
Atomically consumes the `login` (or `step_up`) challenge, locates active passkey (`revoked_at IS NULL`), verifies assertion signature + `expectedOrigin` + `expectedRPID` + `userVerification` + monotonic `signCount`, updates `passkeys.counter` & `last_used_at`, issues a fresh opaque session cookie (`auth_time = NOW()`), and records `LOGIN_SUCCESS` / `STEP_UP_SUCCESS` (or `LOGIN_FAILED` / `PASSKEY_COUNTER_ANOMALY`).

- **Request Body (Zod):**
  - `challengeId`: `z.string().uuid()`
  - `response`: Validated `AuthenticationResponseJSON` (`id`, `rawId`, `response.clientDataJSON`, `response.authenticatorData`, `response.signature`, `response.userHandle?`, `type: "public-key"`)
- **Response `200 OK`** (`Set-Cookie: __Host-passkey_session=...`):
  ```json
  {
    "user": {
      "id": "uuid",
      "handle": "alice",
      "displayName": "Alice"
    },
    "session": {
      "expiresAt": "2026-12-11T00:00:00.000Z",
      "authTime": "2026-12-04T00:00:00.000Z"
    }
  }
  ```
- **Errors:** `400 VALIDATION_ERROR`, `401 CHALLENGE_INVALID_OR_EXPIRED`, `401 WEBAUTHN_VERIFICATION_FAILED`, `401 CREDENTIAL_COUNTER_ANOMALY`, `429 RATE_LIMITED`.

---

### 3.4 Session Management

#### `GET /api/auth/session`
Validates the opaque cookie against `sessions.token_hash` (not revoked, not idle-expired, not absolute-expired), refreshes `last_seen_at`, and returns current user + step-up freshness.
- **Response `200 OK`:**
  ```json
  {
    "authenticated": true,
    "user": { "id": "uuid", "handle": "alice", "displayName": "Alice" },
    "session": {
      "id": "uuid",
      "authTime": "2026-12-04T00:00:00.000Z",
      "expiresAt": "2026-12-11T00:00:00.000Z",
      "stepUpValid": true
    }
  }
  ```
- **Errors:** `401 UNAUTHENTICATED`.

#### `POST /api/auth/logout`
Revokes current session (`revoked_at = NOW()`), clears cookie (`Max-Age=0`), logs `LOGOUT`.
- **Response `200 OK`:** `{ "ok": true }`

#### `POST /api/auth/logout-all`
Revokes **all** active sessions for the authenticated user, clears cookie, logs `LOGOUT_ALL`.
- **Response `200 OK`:** `{ "ok": true, "revokedCount": 3 }`

---

### 3.5 Credential Management (Authenticated)

#### `GET /api/credentials`
Lists active passkeys (`revoked_at IS NULL`) for the signed-in user.
- **Response `200 OK`:**
  ```json
  {
    "credentials": [
      {
        "id": "base64url-cred-id",
        "nickname": "MacBook Touch ID",
        "deviceType": "multiDevice",
        "backedUp": true,
        "transports": ["internal", "hybrid"],
        "aaguid": "fbfc3007-154e-4ecc-8c0b-6e02055707bd",
        "createdAt": "2026-12-01T10:00:00.000Z",
        "lastUsedAt": "2026-12-04T00:00:00.000Z"
      }
    ]
  }
  ```

#### `POST /api/credentials/register/options` *(Requires Step-Up `auth_time <= 5m`)*
Generates `add_credential` registration options with `residentKey: "required"`, `userVerification: "required"`, and `excludeCredentials` containing all active passkeys of the user.
- **Request Body (Zod):** `{ "nickname": z.string().trim().min(1).max(64).optional() }`
- **Response `200 OK`:** `{ "challengeId": "uuid", "options": { ... } }`
- **Errors:** `401 UNAUTHENTICATED`, `403 STEP_UP_REQUIRED`, `429 RATE_LIMITED`.

#### `POST /api/credentials/register/verify` *(Requires Step-Up `auth_time <= 5m`)*
Verifies attestation, inserts new row in `passkeys`, logs `PASSKEY_ADDED`.
- **Request Body (Zod):** `{ "challengeId": z.string().uuid(), "response": RegistrationResponseSchema, "nickname": z.string().trim().min(1).max(64).optional() }`
- **Response `201 Created`:** `{ "credential": { ... } }`

#### `PATCH /api/credentials/:credentialId`
Updates `nickname` on a credential owned by the authenticated user.
- **Request Body (Zod):** `{ "nickname": z.string().trim().min(1).max(64) }`
- **Response `200 OK`:** `{ "credential": { "id": "...", "nickname": "..." } }`
- **Errors:** `404 CREDENTIAL_NOT_FOUND`.

#### `DELETE /api/credentials/:credentialId` *(Requires Step-Up `auth_time <= 5m`)*
Soft-revokes (`revoked_at = NOW()`) a credential owned by the user inside a row-locked transaction.
- **Invariant:** Checks count of active credentials (`revoked_at IS NULL`) for `user_id`. If count `<= 1`, aborts with `409 LAST_CREDENTIAL_PROTECTED`.
- **Response `200 OK`:** `{ "ok": true, "revokedCredentialId": "..." }`
- **Errors:** `401 UNAUTHENTICATED`, `403 STEP_UP_REQUIRED`, `404 CREDENTIAL_NOT_FOUND`, `409 LAST_CREDENTIAL_PROTECTED`.

---

### 3.6 Recovery Codes & Passkey Re-Enrollment

#### `GET /api/recovery/codes/status`
Returns remaining unused recovery code count (`never` returns plaintext codes).
- **Response `200 OK`:**
  ```json
  { "remainingCount": 8, "totalIssued": 10, "batchVersion": 1, "lastGeneratedAt": "2026-12-01T10:00:00.000Z" }
  ```

#### `POST /api/recovery/codes/regenerate` *(Requires Step-Up `auth_time <= 5m`)*
Revokes all prior unused recovery codes (`revoked_at = NOW()`), generates 10 fresh 128-bit CSPRNG codes, stores HMAC-SHA256 digests, logs `RECOVERY_CODES_REGENERATED`, and returns the 10 plaintext codes **once**.
- **Response `201 Created`:** `{ "batchVersion": 2, "recoveryCodes": ["...", "..."] }`

#### `POST /api/recovery/redeem/options`
Validates `{ handle, recoveryCode }` against rate limits and HMAC-SHA256 hashes (constant-time comparison). Does **not** authenticate the user yet; returns a `recovery_enroll` WebAuthn registration challenge so the user must register a new discoverable passkey to complete recovery.
- **Request Body (Zod):**
  - `handle`: `z.string().trim().min(3).max(32)`
  - `recoveryCode`: `z.string().trim().min(16).max(64)`
- **Response `200 OK`:** `{ "challengeId": "uuid", "options": { ...PublicKeyCredentialCreationOptionsJSON... } }`
- **Errors:** `401 RECOVERY_INVALID` (uniform response for missing handle, exhausted codes, or wrong code), `429 RATE_LIMITED`.

#### `POST /api/recovery/redeem/verify`
In a single PostgreSQL transaction:
1. Atomically consumes `recovery_enroll` challenge (`consumed_at = NOW()`).
2. Atomically consumes the bound recovery code (`UPDATE recovery_codes SET used_at = NOW() WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL`).
3. Verifies new discoverable passkey attestation (`AUTH_ORIGIN`, `AUTH_RP_ID`, `requireUserVerification: true`).
4. Inserts new passkey, revokes all prior sessions (`sessions.revoked_at = NOW()`), issues a fresh opaque session cookie, and logs `RECOVERY_REDEEMED`.
- **Request Body (Zod):** `{ "challengeId": z.string().uuid(), "response": RegistrationResponseSchema, "nickname": z.string().trim().min(1).max(64).optional() }`
- **Response `200 OK`** (`Set-Cookie: __Host-passkey_session=...`):
  ```json
  {
    "user": { "id": "uuid", "handle": "alice", "displayName": "Alice" },
    "credential": { "id": "...", "nickname": "Recovery Passkey", "deviceType": "singleDevice", "backedUp": false },
    "remainingRecoveryCodes": 9
  }
  ```

---

### 3.7 Audit Events

#### `GET /api/audit/events`
Returns paginated security audit events for the authenticated user (`limit` default `25`, max `100`; cursor-based pagination via `beforeId`).
- **Query Params (Zod):**
  - `limit`: `z.coerce.number().int().min(1).max(100).default(25)`
  - `beforeId`: `z.coerce.number().int().positive().optional()`
- **Response `200 OK`:**
  ```json
  {
    "events": [
      {
        "id": 42,
        "eventType": "LOGIN_SUCCESS",
        "outcome": "success",
        "credentialId": "base64url-cred-id",
        "metadata": { "deviceType": "multiDevice" },
        "createdAt": "2026-12-04T00:00:00.000Z"
      }
    ],
    "nextBeforeId": 18
  }
  ```
- **Audit Event Types:** `ACCOUNT_CREATED`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `STEP_UP_SUCCESS`, `LOGOUT`, `LOGOUT_ALL`, `PASSKEY_ADDED`, `PASSKEY_RENAMED`, `PASSKEY_REVOKED`, `PASSKEY_COUNTER_ANOMALY`, `RECOVERY_CODES_GENERATED`, `RECOVERY_CODES_REGENERATED`, `RECOVERY_REDEEM_FAILED`, `RECOVERY_REDEEMED`, `RATE_LIMIT_TRIGGERED`.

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
| `403` | `STEP_UP_REQUIRED` | Session `auth_time` older than 5 minutes; fresh passkey assertion required. |
| `404` | `CREDENTIAL_NOT_FOUND` | Credential ID does not belong to current user or already revoked. |
| `409` | `HANDLE_TAKEN` | Account handle already registered. |
| `409` | `CREDENTIAL_ALREADY_REGISTERED` | Passkey credential ID already exists. |
| `409` | `LAST_CREDENTIAL_PROTECTED` | Cannot delete the last active passkey on an account. |
| `429` | `RATE_LIMITED` | Sliding-window or backoff limit exceeded (see `Retry-After`). |
