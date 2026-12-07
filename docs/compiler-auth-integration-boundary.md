# Compiler–Auth Integration Trust Boundary (`packages/auth-session`)

This document defines the server-side security trust boundary connecting **`apps/passkey-auth/`** (WebAuthn authentication authority) and the future protected **`/compiler/*`** workspace via **`packages/auth-session/`** (`@passkey-auth/auth-session`).

---

## 1. Single Public HTTPS Origin Architecture

Both applications are exposed behind a single TLS reverse proxy under **one** public HTTPS origin (`https://app.example.com`):

| Public Path Scope | Upstream Service | Responsibility |
| :--- | :--- | :--- |
| **`/auth/*`** | `apps/passkey-auth` | All WebAuthn/FIDO2 passkey registration, usernameless login, step-up verification, credential management, one-time recovery codes, and session issuance/revocation. |
| **`/compiler/*`** | Protected Compiler Workspace | Authenticated policy-compiler UI & APIs consuming server-side session checks from `packages/auth-session/`. Contains **zero** passkey cryptography, challenge generation, or credential verification code. |

### Trust Separation Guarantees
- **WebAuthn exclusivity:** Every `@simplewebauthn/*` ceremony, challenge storage row, and public-key operation lives solely inside `apps/passkey-auth/`. `packages/auth-session/` has zero WebAuthn dependencies.
- **No client-side tokens:** No JWTs, bearer headers, raw session tokens, or private keys ever appear in `localStorage`, `sessionStorage`, URL query parameters, browser logs, or client-readable cookies.
- **Fail-closed server runtime:** `assertServerRuntime()` throws `403 SERVER_RUNTIME_REQUIRED` if any `packages/auth-session/` helper is imported into a browser context.

---

## 2. Opaque Session Cookie & Server Validation Flow

```text
Browser                    Reverse Proxy              /compiler/* Server              PostgreSQL (opaque_sessions)
  │                              │                            │                                  │
  ├─ GET /compiler/workspace ───►├─ route /compiler/* ──────►│                                  │
  │  Cookie: __Host-session=<t>  │                            ├─ parseSessionCookieHeader()      │
  │                              │                            ├─ sha256(token) ─────────────────►│
  │                              │                            │◄─ {userId, role, authTime,       │
  │                              │                            │    expiresAt, absoluteExpiresAt, │
  │                              │                            │    revokedAt, userStatus}        │
  │                              │                            ├─ validate idle/abs/revoked/role  │
  │                              │                            ├─ touchSession() ────────────────►│
  │◄─ 200 (Set-Cookie sliding) ──┤◄───────────────────────────┤   AuthorizationContext only      │
```

### Cookie Contract (`__Host-session`)
- **Name:** `__Host-session` (`SESSION_COOKIE_NAME`)
- **Flags:** `Path=/; HttpOnly; SameSite=Lax; Max-Age=<ttl>` plus `Secure` in production (`NODE_ENV=production` or `https://` origin)
- **Domain scope:** **No `Domain` attribute** (RFC 6265bis `__Host-` prefix enforces strict host-only origin binding across `/auth/*` and `/compiler/*` on the same host)
- **Parsing defenses:** Rejects duplicate `__Host-session` cookie pairs (cookie-tossing ambiguity), control characters, quotes, JWT dot formats, oversized headers (`> 8192` bytes), and tokens failing `/^[A-Za-z0-9_-]{32,128}$/`.

---

## 3. Server-Side Guards & Authorization Context (`packages/auth-session/`)

Protected compiler server handlers and Server Components must call only these exported server helpers (`packages/auth-session/src/index.ts`):

| Helper | Purpose | Failure Behavior |
| :--- | :--- | :--- |
| `requireAuthenticatedUser(req, deps)` | Validates `__Host-session` against server-side hashed session store (unrevoked, active user, within idle & absolute TTLs, valid role), slides idle expiry. | Throws `AuthSessionError` (`401`: `UNAUTHENTICATED`, `MALFORMED_COOKIE`, `SESSION_EXPIRED`, `SESSION_REVOKED`, `UNKNOWN_ROLE_DENIED`). |
| `requireRole(ctxOrReq, allowedRoles)` | Enforces role allowlist (`user`, `admin`). | Default **deny**: unknown, empty, or missing roles or empty `allowedRoles` throw `403 FORBIDDEN`. |
| `requireRecentPasskeyVerification(ctxOrReq, maxAgeSec?)` | Ensures `authTime` is within freshness window (default `300s`). | Throws `403 STEP_UP_REQUIRED`, directing the user back to `/auth/*` step-up verification. |
| `guardCompilerRoute(req, deps, roles)` | Route-level gate for SSR `/compiler/*` pages. | Anonymous/expired/revoked/malformed -> safe redirect to `/auth/sign-in`; forbidden role -> `403 FORBIDDEN`. |
| `assertValidSameOriginCsrf(req, config, opts)` | CSRF guard for `POST`, `PUT`, `PATCH`, `DELETE`. | Enforces exact `AUTH_ORIGIN` / `allowedOrigins`, blocks `Sec-Fetch-Site: cross-site`, rejects missing origin signals, and validates JSON `Content-Type`. |

### Minimal Authorization Context (`AuthorizationContext`)
Server boundaries pass strictly:
- `userId: string`
- `role: 'user' | 'admin'`
- `sessionId: string`
- `authTime: Date`
- `expiresAt: Date`
- `absoluteExpiresAt: Date`

Raw session tokens, SHA-256 token hashes, WebAuthn credential IDs, public keys, recovery codes, and unnecessary PII are excluded from the shared authorization contract.

---

## 4. Redirect & Role Invariants

### Safe Sign-In Redirects (`redirect.ts`)
- Unauthenticated `/compiler/*` requests redirect strictly to `/auth/sign-in` (or `/auth/sign-in?returnTo=<encoded_local_compiler_path>`).
- `sanitizeCompilerReturnTo()` and `isApprovedCompilerReturnUrl()` accept **only** normalized relative `/compiler` or `/compiler/*` paths and strip sensitive query keys (`token`, `jwt`, `session`, `auth`, `bearer`, `secret`).
- Blocks external URLs (`https://evil.example.com`), protocol-relative paths (`//evil.example.com`), backslashes (`/\evil.example.com`), encoded slash/dot bypasses (`/%2f`, `/%5c`, `/compiler/%2e%2e/auth`, double encoding `%25`), `@` authority tricks, and `javascript:` / `data:` URIs—falling back cleanly to `/compiler` or `/auth/sign-in`.

### Default-Deny Roles
- Only `'user'` and `'admin'` are recognized (`VALID_ROLES`).
- When connecting the existing PostgreSQL schema (`users` table) to the compiler workspace in a future migration, add an explicit constrained `role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin'))` column populated via SQL migration—never derive roles from client cookies, query params, or headers.

---

## 5. Automated Verification Mapping

Tests live in [packages/auth-session/src/tests/auth-session.test.ts](file:///c:/Users/chakr/Password_Policy_Compiler/ON_PROJECT/packages/auth-session/src/tests/auth-session.test.ts):
- Anonymous `/compiler/*` access & safe redirect (`/auth/sign-in`)
- Valid `user` and `admin` session validation + sliding idle TTL + minimal context
- Idle and absolute session expiry denial + cookie clearing directive
- Session revocation & post-logout denial
- Malformed, duplicate, JWT-like, quoted, and oversized `__Host-session` cookie rejection
- Strict role enforcement and default-deny on missing/unknown roles
- Fresh passkey verification check (`authTime <= 300s` vs `403 STEP_UP_REQUIRED`)
- Open-redirect attack matrix (`https://`, `//`, `/\`, `/%2f`, `..`, `@`, `javascript:`, sensitive query stripping)
- Same-origin CSRF & Content-Type enforcement + browser runtime fail-closed check
