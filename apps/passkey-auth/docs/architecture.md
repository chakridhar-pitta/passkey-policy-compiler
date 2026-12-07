# Architecture Specification — `apps/passkey-auth`

> **Status:** Technical Design Only (No implementation files exist yet)  
> **Location:** `apps/passkey-auth/` (isolated from `src/`, `resilient/`, and `web/` in `ON_PROJECT`)

---

## 1. System Overview & Goals

`apps/passkey-auth` is a standalone, **passkey-first, passwordless** WebAuthn/FIDO2 authentication web application and Relying Party (RP) service. It provides phishing-resistant account creation, passwordless sign-in, multi-passkey credential management, opaque server-side sessions, cryptographic audit logging, rate limiting, and offline high-entropy recovery codes.

### Core Architectural Principles

1. **Zero Passwords, Zero OTP Fallbacks:** Authentication relies exclusively on FIDO2/WebAuthn public-key credentials (passkeys). There are no passwords, no SMS/email OTP fallbacks, and no client-side-only authentication checks.
2. **Strict RP & Origin Isolation:** Every WebAuthn registration and authentication ceremony enforces exact `AUTH_ORIGIN` and `AUTH_RP_ID` validation server-side. Production deployments strictly require HTTPS.
3. **Opaque Server-Side Sessions:** Authenticated state is represented solely by an opaque CSPRNG session token carried in an `HttpOnly`, `Secure` (production), `SameSite=Lax` cookie (`__Host-passkey_session` under HTTPS) whose SHA-256 digest is stored in PostgreSQL. No JWTs or credentials are ever stored in `localStorage` or `sessionStorage`.
4. **Zero Biometric Data Collection:** Local biometric or PIN verification occurs entirely inside the user's authenticator hardware/OS. The server receives only signed WebAuthn assertions and `UP`/`UV` flags.
5. **Complete Isolation from Password-Policy Compiler:** The existing C++ password-policy compiler (`src/`), Python resilient pipeline (`resilient/`), and static HTML compiler studio (`web/`) remain completely separate and unmodified. `apps/passkey-auth` shares no runtime process, build step, or database with them.

---

## 2. Technology Stack

| Layer | Choice | Notes |
| :--- | :--- | :--- |
| **Runtime** | Node.js (Current LTS, e.g., v22 LTS) | Native WebCrypto / `node:crypto` CSPRNG and timing-safe comparisons. |
| **Language** | TypeScript (`"strict": true`) | `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, zero `any`. |
| **Package Manager** | `pnpm` workspace | Root `pnpm-workspace.yaml` scoped to `apps/passkey-auth` (and future `packages/*` if needed). |
| **Web UI & API** | Next.js (App Router) | Server Components for initial session-gated rendering; Route Handlers (`/api/**`) for WebAuthn JSON ceremonies and JSON APIs. |
| **WebAuthn** | `@simplewebauthn/server` & `@simplewebauthn/browser` | Standards-compliant FIDO2 ceremony generation, CBOR/COSE verification, and browser Conditional UI (`useBrowserAutofill`). |
| **Database & ORM** | PostgreSQL + Drizzle ORM | Relational schema with strict foreign keys, unique constraints, transactions, and parameterized queries. |
| **Validation** | Zod | Strict validation of all API request bodies, query params, WebAuthn responses, and boot-time environment variables. |

---

## 3. Planned `pnpm` Workspace & Directory Structure

```text
apps/passkey-auth/
├── docs/
│   ├── architecture.md             # System & data architecture (this document)
│   ├── threat-model.md             # Trust boundaries, STRIDE & WebAuthn threat analysis
│   ├── security-decisions.md       # Formal security ADRs and rationale
│   └── api-contract.md             # Exact HTTP routes, Zod schemas & error codes
├── package.json                    # App dependencies (next, drizzle-orm, pg, zod, @simplewebauthn/*)
├── pnpm-workspace.yaml             # Scoped pnpm workspace definition
├── tsconfig.json                   # TypeScript strict configuration
├── drizzle.config.ts               # Drizzle Kit migration configuration
├── next.config.ts                  # Security headers (CSP, HSTS in prod, X-Frame-Options)
├── .env.example                    # Non-secret template documenting required env vars
├── drizzle/                        # Versioned SQL migrations
└── src/
    ├── env.ts                      # Boot-time Zod env parser (fails fast on invalid AUTH_ORIGIN/AUTH_RP_ID)
    ├── db/
    │   ├── index.ts                # PostgreSQL pool + Drizzle client
    │   └── schema.ts               # Drizzle schema definitions
    ├── lib/
    │   ├── webauthn/               # Ceremony options & verification wrappers around @simplewebauthn/server
    │   ├── session/                # Opaque token generation, SHA-256 hashing, cookie helpers, step-up checks
    │   ├── recovery/               # CSPRNG recovery-code generation, peppered hashing & atomic redemption
    │   ├── rate-limit/             # Atomic sliding-window / token-bucket limiter backed by PostgreSQL
    │   ├── audit/                  # Append-only structured audit event writer (with HMAC-pseudonymized IP)
    │   └── security/               # Exact Origin / Sec-Fetch-Site CSRF guard & request ID helpers
    ├── app/
    │   ├── layout.tsx
    │   ├── page.tsx                # Landing / sign-in & account creation entry
    │   ├── account/page.tsx        # Session-protected credential management, recovery & audit UI
    │   ├── recover/page.tsx        # Recovery-code + mandatory passkey re-enrollment flow
    │   └── api/
    │       ├── health/route.ts
    │       ├── auth/
    │       │   ├── register/{options,verify}/route.ts
    │       │   ├── login/{options,verify}/route.ts
    │       │   ├── session/route.ts
    │       │   ├── logout/route.ts
    │       │   └── logout-all/route.ts
    │       ├── credentials/
    │       │   ├── route.ts
    │       │   ├── [credentialId]/route.ts
    │       │   └── register/{options,verify}/route.ts
    │       ├── recovery/
    │       │   ├── codes/{regenerate,status}/route.ts
    │       │   └── redeem/{options,verify}/route.ts
    │       └── audit/events/route.ts
    └── tests/
        ├── unit/                   # Env validation, origin guard, recovery hashing, rate-limit math
        └── integration/            # Virtual authenticator / WebAuthn ceremony & session DB tests
```

---

## 4. Trust Boundaries & Deployment Topology

```mermaid
flowchart LR
    User["User Agent + Platform/Hardware Authenticator<br/>(TouchID / Windows Hello / YubiKey)"]
    Proxy["HTTPS Reverse Proxy / TLS Terminator<br/>(Production: TLS 1.2/1.3 Mandatory)"]
    App["Next.js App Router Server<br/>(Server Components + /api/** Route Handlers)"]
    DB[("PostgreSQL<br/>(users, passkeys, challenges,<br/>sessions, recovery_codes,<br/>audit_events, rate_limits)")]

    User <-->|"HTTPS (Prod) / http://localhost (Dev)<br/>__Host-passkey_session Cookie + JSON"| Proxy
    Proxy <-->|"Forwarded TLS / Internal Network"| App
    App <-->|"TLS / Parameterized Drizzle Queries"| DB
```

- **Untrusted Boundary:** Everything outside the Next.js server process (`User Agent`, HTTP headers, JSON payloads, cookies, query strings) is untrusted and validated with Zod and exact `AUTH_ORIGIN` checks.
- **Authenticator Boundary:** Private keys and biometric templates never leave the authenticator. The server verifies cryptographic assertions using `@simplewebauthn/server` against stored COSE public keys.
- **Database Boundary:** PostgreSQL stores only opaque hashed session tokens, hashed recovery codes, public keys, non-secret challenge records, and pseudonymized audit logs.

---

## 5. PostgreSQL + Drizzle ORM Data Model

### 5.1 Entity Relationships

```mermaid
erDiagram
    users ||--o{ passkeys : owns
    users ||--o{ sessions : holds
    users ||--o{ recovery_codes : has
    users ||--o{ webauthn_challenges : initiates
    users ||--o{ audit_events : generates

    users {
        uuid id PK
        text handle UK "Immutable URL-safe unique handle / username"
        text webauthn_user_id UK "Base64url 32-byte opaque WebAuthn userHandle"
        text display_name
        text status "active | locked | deleted"
        timestamptz created_at
        timestamptz updated_at
    }

    passkeys {
        text id PK "Base64url WebAuthn credentialID"
        uuid user_id FK
        bytea public_key "COSE public key bytes"
        bigint counter "Last verified signCount"
        text device_type "singleDevice | multiDevice"
        boolean backed_up
        text[] transports
        text aaguid "Authenticator AAGUID"
        text nickname "User-assigned label"
        timestamptz created_at
        timestamptz last_used_at
        timestamptz revoked_at "Nullable soft-revocation / audit retention"
    }

    webauthn_challenges {
        uuid id PK
        text challenge UK "Base64url 32-byte CSPRNG challenge"
        text ceremony_type "signup | login | add_credential | step_up | recovery_enroll"
        uuid user_id FK "Nullable for discoverable login"
        text pending_handle "Used during signup before user row exists"
        text pending_display_name
        text webauthn_user_id "Generated opaque userHandle for signup"
        timestamptz expires_at
        timestamptz consumed_at "Atomic single-use guard"
        timestamptz created_at
    }

    sessions {
        uuid id PK
        uuid user_id FK
        text token_hash UK "SHA-256 hex of opaque 256-bit cookie token"
        text credential_id "Passkey used to create/elevate session"
        timestamptz auth_time "Last strong WebAuthn assertion (for step-up)"
        timestamptz last_seen_at
        timestamptz expires_at
        timestamptz revoked_at
        text ip_hmac
        text user_agent_hash
        timestamptz created_at
    }

    recovery_codes {
        uuid id PK
        uuid user_id FK
        text code_hash "HMAC-SHA256(RECOVERY_PEPPER, user_id + ':' + canonical_code)"
        integer batch_version
        timestamptz used_at
        timestamptz revoked_at
        timestamptz created_at
    }

    audit_events {
        bigserial id PK
        uuid user_id FK "Nullable for anonymous/failed login attempts"
        text event_type
        text outcome "success | failure | blocked"
        text credential_id
        uuid session_id
        text request_id
        text ip_hmac
        jsonb metadata "Strict allowlisted non-secret context"
        timestamptz created_at
    }

    rate_limits {
        text bucket_key PK "e.g. login_ip:<hmac> or recovery_user:<uuid>"
        integer count
        timestamptz window_start
        timestamptz blocked_until
    }
```

### 5.2 Key Schema Invariants

- **Opaque `webauthn_user_id`:** 32 random bytes (base64url-encoded), independent of any mutable email or handle, ensuring privacy and stable `userHandle` matching during discoverable login.
- **Active Passkey Uniqueness:** `passkeys.id` is unique globally; active passkeys satisfy `revoked_at IS NULL`.
- **Single-Use Challenges:** Challenge verification MUST atomically update `consumed_at = NOW()` inside a serializable/row-locked transaction (`WHERE challenge = $1 AND ceremony_type = $2 AND consumed_at IS NULL AND expires_at > NOW()`).
- **Hashed Tokens Only:** Raw session tokens and raw recovery codes never touch PostgreSQL.

---

## 6. Core Ceremony & Lifecycle Flows

### 6.1 Account Creation with a Discoverable Passkey

```mermaid
sequenceDiagram
    actor User
    participant Browser as Next.js Client (@simplewebauthn/browser)
    participant Server as Next.js API Route
    participant DB as PostgreSQL

    User->>Browser: Enter handle & displayName, click "Create Account"
    Browser->>Server: POST /api/auth/register/options { handle, displayName }
    Server->>DB: Check handle availability & rate limit
    Server->>DB: Insert webauthn_challenges (ceremony_type='signup', TTL=120s, opaque 32B webauthn_user_id)
    Server-->>Browser: PublicKeyCredentialCreationOptionsJSON<br/>(rp.id=AUTH_RP_ID, residentKey='required', userVerification='required')
    Browser->>User: navigator.credentials.create() -> Authenticator prompt
    User-->>Browser: Signed attestation response
    Browser->>Server: POST /api/auth/register/verify { challengeId, attestation }
    Server->>DB: Atomically consume challenge (DELETE/UPDATE WHERE consumed_at IS NULL AND expires_at > NOW())
    Server->>Server: verifyRegistrationResponse() checking expectedOrigin=AUTH_ORIGIN, expectedRPID=AUTH_RP_ID, requireUserVerification=true
    Server->>DB: TX: Insert users + Insert passkeys + Insert 10 hashed recovery_codes + Insert sessions + Insert audit_events
    Server-->>Browser: 201 Created + Set-Cookie (__Host-passkey_session) + one-time recoveryCodes[] display
```

- **Note on handle availability:** If a handle is already registered and verified, `POST /api/auth/register/options` returns a deterministic conflict (`409` or generic error per product enumeration preference—see `threat-model.md` §4.5 and `api-contract.md`). Account rows are **never** persisted until the WebAuthn attestation succeeds, preventing abandoned/squatted unverified accounts.

### 6.2 Passwordless Sign-In (Discoverable Passkey & Conditional UI)

```mermaid
sequenceDiagram
    actor User
    participant Browser as Next.js Client
    participant Server as Next.js API Route
    participant DB as PostgreSQL

    Browser->>Server: POST /api/auth/login/options { handle? }
    Server->>DB: Insert webauthn_challenges (ceremony_type='login', TTL=120s)
    Note right of Server: If handle omitted: allowCredentials=[] (discoverable / autofill)<br/>If handle provided & active: allowCredentials=user's active passkey IDs
    Server-->>Browser: PublicKeyCredentialRequestOptionsJSON (rpId=AUTH_RP_ID, userVerification='required')
    Browser->>User: Conditional autofill or explicit passkey prompt
    User-->>Browser: Signed assertion (includes credentialID & userHandle)
    Browser->>Server: POST /api/auth/login/verify { challengeId, assertion }
    Server->>DB: Atomically consume challenge + Lookup passkeys JOIN users (revoked_at IS NULL)
    Server->>Server: verifyAuthenticationResponse() checking expectedOrigin=AUTH_ORIGIN, expectedRPID=AUTH_RP_ID, requireUserVerification=true
    Server->>Server: Validate signCount monotonicity (if stored counter > 0 or newCounter > 0)
    Server->>DB: TX: Update passkeys.counter & last_used_at + Insert new sessions row + Insert audit_events
    Server-->>Browser: 200 OK + Set-Cookie (__Host-passkey_session)
```

### 6.3 Credential Management & Step-Up Verification

1. **Listing credentials:** `GET /api/credentials` returns non-secret metadata for the authenticated user's active passkeys (`id`, `nickname`, `deviceType`, `backedUp`, `transports`, `aaguid`, `createdAt`, `lastUsedAt`).
2. **Adding an additional passkey:** Requires an active session **plus** recent WebAuthn verification (`auth_time` within 5 minutes, otherwise returns `403 STEP_UP_REQUIRED` prompting `login/options` with `ceremony_type='step_up'`). Registers the new credential with `excludeCredentials` populated by existing active passkeys to prevent duplicate enrollment on the same authenticator.
3. **Renaming a passkey:** `PATCH /api/credentials/:credentialId` updates `nickname` (Zod-validated string, 1–64 chars).
4. **Revoking a passkey:** `DELETE /api/credentials/:credentialId` requires recent step-up auth (`auth_time` <= 5 min) and **enforces last-credential protection**: if the user has only `1` active passkey remaining, deletion is rejected (`409 LAST_CREDENTIAL_PROTECTED`) so the user cannot accidentally lock themselves out.

### 6.4 Opaque Server-Side Sessions

- **Token format:** 32 random bytes (`crypto.randomBytes(32)`) encoded as base64url (256 bits of entropy).
- **Storage:** Only `SHA-256(token)` is persisted in `sessions.token_hash`.
- **Cookie attributes:**
  - Production (`NODE_ENV=production` / HTTPS `AUTH_ORIGIN`): `__Host-passkey_session=<token>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`
  - Local development (`http://localhost:*`): `passkey_session=<token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`
- **Lifetimes:** Sliding idle window (`7 days`) bounded by an absolute max lifetime (`30 days` from `created_at`).
- **Session rotation & revocation:** Login, step-up authentication, and recovery redemption issue a brand-new `sessions` row (and recovery redemption revokes prior active sessions by default). `POST /api/auth/logout` revokes the current session; `POST /api/auth/logout-all` revokes all sessions for `user_id`.

### 6.5 Recovery Codes & Account-Loss Handling

- **Generation:** On account creation (and upon explicit `POST /api/recovery/codes/regenerate` after step-up auth), the server generates **10 single-use recovery codes**, each with **80 bits or 128 bits** of CSPRNG entropy (standardized on **128-bit** / 16 random bytes rendered as 8 groups of 4 Crockford Base32 characters, e.g. `ABCD-EFGH-...`, ~26 chars without checksum/padding ambiguity).
- **Storage:** Canonicalized (uppercase, stripped hyphens) and hashed with `HMAC-SHA256(RECOVERY_PEPPER, "${userId}:${canonicalCode}")`. Raw codes are shown **once** in the generation response and never retrievable again.
- **Redemption flow (no password/OTP fallback):**
  1. User provides `{ handle, recoveryCode }` to `POST /api/recovery/redeem/options`.
  2. Server verifies rate limit, looks up user, checks all unconsumed `recovery_codes` in constant-time/HMAC lookup, and—without creating a full session yet—creates a short-lived `ceremony_type='recovery_enroll'` WebAuthn challenge bound to that `recovery_code.id`.
  3. User completes `navigator.credentials.create()` for a **new discoverable passkey**.
  4. In `POST /api/recovery/redeem/verify`, inside a single PostgreSQL transaction:
     - Atomically mark `webauthn_challenges.consumed_at = NOW()`.
     - Atomically mark `recovery_codes.used_at = NOW()` (`WHERE id = $1 AND used_at IS NULL`).
     - Insert the new passkey into `passkeys`.
     - Revoke all prior sessions in `sessions` (and optionally flag prior passkeys for review).
     - Issue a fresh opaque session and emit `RECOVERY_REDEEMED` audit event.
- **Account-Loss Handling (All Passkeys AND All Recovery Codes Lost):**
  - Self-serve authentication **fails closed**. There is no SMS OTP, email magic link, security question, or support-bypass button.
  - Lost accounts can only be handled through an out-of-band verified identity/administrative process (for managed enterprise deployments, an offline hardware-verified admin procedure) or are permanently unrecoverable (for zero-trust self-serve deployments), preventing social-engineering and SIM-swap account takeovers.

---

## 7. Deployment Environment Variables

All environment variables are parsed and validated at server startup via a strict Zod schema in `src/env.ts`; startup aborts immediately if any required variable is missing or malformed.

| Variable | Required | Validation / Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `NODE_ENV` | Yes | `'development' \| 'test' \| 'production'` | Controls cookie `__Host-` prefix, HTTPS enforcement, error verbosity. |
| `AUTH_ORIGIN` | **Yes** | Valid URL with no trailing slash, path, query, or fragment. **Must use `https://` when `NODE_ENV=production`** (only `http://localhost` / `http://127.0.0.1` permitted in dev/test). | Exact `expectedOrigin` for `@simplewebauthn/server` and strict CSRF `Origin` validation. |
| `AUTH_RP_ID` | **Yes** | Valid hostname matching `new URL(AUTH_ORIGIN).hostname` (or a registrable parent domain of `AUTH_ORIGIN` hostname; exact match recommended). | WebAuthn Relying Party ID (`rpId` / `expectedRPID`). |
| `AUTH_RP_NAME` | Yes | Non-empty string (1–64 chars), e.g. `Passkey Auth`. | Human-readable Relying Party name shown in authenticator prompts. |
| `DATABASE_URL` | Yes | Valid `postgres://` or `postgresql://` connection string. | PostgreSQL connection string for Drizzle ORM. |
| `RECOVERY_PEPPER` | Yes | High-entropy secret (`>= 32` hex/base64 bytes). | Server-side HMAC-SHA256 key for recovery-code hashes. |
| `AUDIT_HASH_KEY` | Yes | High-entropy secret (`>= 32` bytes). | HMAC-SHA256 key for pseudonymizing client IPs and User-Agents in `sessions` & `audit_events`. |
| `TRUSTED_PROXY_COUNT` | No (default `0`) | Non-negative integer (`0..5`). | Determines how `X-Forwarded-For` is parsed behind known TLS reverse proxies. |

> **Mandatory Production Requirement:** In production (`NODE_ENV=production`), `AUTH_ORIGIN` **MUST** be an `https://` origin and every incoming WebAuthn ceremony and state-changing request MUST match `AUTH_ORIGIN` exactly (never derived dynamically from untrusted `Host` or `X-Forwarded-Host` headers).

---

## 8. Explicit Non-Goals

The following are **explicitly out of scope** and prohibited by design in `apps/passkey-auth`:

1. **No passwords or password-hash authentication:** Users never set, enter, or reset passwords.
2. **No integration with the `ON_PROJECT` password-policy compiler at runtime:** The C++ compiler (`src/`), Python resilient pipeline (`resilient/`), and static studio (`web/`) are unrelated to passwordless WebAuthn authentication.
3. **No fake authentication or client-side-only verification:** No demo bypasses, mock logins, or trust in client-asserted identity.
4. **No JWTs in `localStorage` or `sessionStorage`:** All sessions are opaque server-side tokens in `HttpOnly` cookies.
5. **No biometric data collection or storage:** Never request, transmit, or persist fingerprint/face templates or raw authenticator attestation photos.
6. **No SMS, voice, or email OTP fallback:** No downgrade path to weak possession factors.
7. **No OAuth/OIDC social login or multi-tenant enterprise SSO** in v1.
8. **No application implementation in this phase:** Only the four design documents in `apps/passkey-auth/docs/` are authored until design review is approved.
