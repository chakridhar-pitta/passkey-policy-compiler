# Protected Compiler Workspace Threat Model

## 1. System Architecture & Trust Boundaries

The integrated system operates under a **single HTTPS public origin** (e.g., `https://app.example.com`), routed at the reverse proxy layer into two isolated Next.js runtime zones backed by one shared PostgreSQL database (`passkey-auth` schema + `compiler-workspace` tables) and shared server-only authorization library (`@passkey-auth/auth-session`):

```mermaid
flowchart LR
  Browser["Browser (HTTPS Single Origin)"] -->|"https://origin/auth/*"| RP["Reverse Proxy (TLS + HSTS)"]
  Browser -->|"https://origin/compiler/*"| RP
  RP -->|"/auth/*"| AuthApp["apps/passkey-auth (Passkey WebAuthn + Recovery + Sessions)"]
  RP -->|"/compiler/*"| CompilerApp["apps/compiler-workspace (No WebAuthn, Server-Protected UI & API)"]
  AuthApp <-->|"@simplewebauthn / pg"| PG["PostgreSQL (users, webauthn_credentials, opaque_sessions, compiler_*)"]
  CompilerApp <-->|"@passkey-auth/auth-session / pg"| PG
  CompilerApp -->|"Containment & 0600 Root"| Artifacts["Private Validator Artifact Store (COMPILER_STORAGE_DIR)"]
  CompilerApp -.->|"Never invoked un-sandboxed; fixed path opt-in only"| NativeCompiler["Legacy Native Binary Boundary"]
```

### Primary Trust Boundaries
1. **Browser <-> Reverse Proxy (Untrusted Internet Boundary):**
   - All requests are unauthenticated until `__Host-session` is verified against `opaque_sessions`.
   - No JWTs, session tokens, private keys, challenges, or biometric data live in `localStorage`, `sessionStorage`, or URL fragments.
   - Strict CSP (`default-src 'self'; script-src 'self' 'nonce-...' 'strict-dynamic'; frame-ancestors 'none'; object-src 'none'`), `X-Frame-Options: DENY`, non-wildcard CORS (`buildCorsHeaders`), and `Origin`/`Referer` + `Sec-Fetch-Site` CSRF validation gate browser execution and state transitions.
2. **`apps/passkey-auth` <-> `apps/compiler-workspace` (Ceremony vs. Consumer Boundary):**
   - **Passkey isolation:** `@simplewebauthn/*` libraries, WebAuthn ceremonies, recovery code verification, and credential CRUD exist strictly in `apps/passkey-auth/`.
   - **Compiler portal isolation:** `apps/compiler-workspace/` contains zero WebAuthn ceremonies and zero password/login forms, relying strictly on `packages/auth-session/` (`requireAuthenticatedUser()`, `requireRole()`, `requireRecentPasskeyVerification()`) to validate server-side sessions in PostgreSQL.
   - Notice: legacy `web/Enhanced_Compiler.html` is **never** served under `public/` or `/compiler/*`.
3. **Application Process <-> Shared PostgreSQL & Private Disk Storage:**
   - Sessions stored only as SHA-256 digests (`opaque_sessions.token_hash`).
   - Artifacts stored in user-scoped directories under `COMPILER_STORAGE_DIR` (`0700` dir / `0600` file, containment-checked via `resolveContainmentPath`), never inside `public/`.
   - Export links use short-lived HMAC-SHA256 signatures bound to `(artifactId, ownerUserId, expiresEpochSeconds)`.
4. **Compiler Execution Boundary:**
   - `POST /compiler/api/pipeline/compile` validates input strictly via Zod + `validateNativeDslInput` (`<= 32 KB`, printable ASCII) before running the fixed C++ 8-stage pipeline (`Agent 0` input guard -> `Agent 7` audit/test) via non-shell `execFile`.
   - `native-runner.ts` disables un-sandboxed native CLI stages (`DISABLED_SANDBOX_ACTIONS` has 3 disabled flags: `--simulate-attacks`, `--interactive`, `--shell`) and refuses non-absolute or unallowlisted executable paths (`runFixedStageBinary`).

---

## 2. Session Lifecycle & Step-Up Authentication

| Lifecycle Stage | Mechanism | Enforcement Location |
|---|---|---|
| **Creation** | WebAuthn passkey assertion verification in `apps/passkey-auth`; generates CSPRNG token, stores `SHA-256(token)` in `opaque_sessions` | `apps/passkey-auth` |
| **Transport** | `Set-Cookie: __Host-session=<token>; HttpOnly; SameSite=Lax; Path=/; Secure` (production HTTPS, no `Domain` attribute) | Both apps via `@passkey-auth/auth-session` |
| **Validation** | Parses `__Host-session` (fails closed on malformed/duplicate cookies or JWT shapes), queries PostgreSQL, rejects revoked/locked/expired sessions, extends idle TTL on active use (`touchSession`), enforces `SESSION_ABSOLUTE_TTL_SECONDS` | `packages/auth-session` (`validateServerSession`, `requireAuthenticatedUser`) |
| **Fresh Passkey Step-Up** | Sensitive actions (`POST /compiler/api/artifacts/[id]/export-link`, `GET .../download`) check `(now - session.authTime) <= RECENT_PASSKEY_MAX_AGE_SECONDS` (default 300s). Stale sessions receive `403 STEP_UP_REQUIRED` and must re-verify in `/auth/account` or sign in again | `packages/auth-session` (`requireRecentPasskeyVerification`) |
| **Termination** | `POST /compiler/api/logout` sets `opaque_sessions.revoked_at = NOW()` and emits cleared `Max-Age=0` cookie | `apps/compiler-workspace/src/app/compiler/api/logout/route.ts` |

---

## 3. Data Flow & Redaction Controls

- **Sensitive inputs (DSL policies, compiled C++ artifacts, session cookies, DB URLs, signing secrets):**
  - Never written to application stdout JSON logs (`redactCompilerLogValue()` replaces keys matching `token`, `cookie`, `secret`, `password`, `dslSource`, `generatedCpp`, `publicKey`, emails, DSNs, and OS paths with `[REDACTED*]`).
  - Never stored in `compiler_audit_events` (stores only UUIDs, event type, outcome, opaque `resource_id`, safe `reason_code`, `request_id`, timestamp).
  - Never included in API error responses or React error boundaries (`error.tsx`, `global-error.tsx`, `not-found.tsx` emit error codes + `requestId` or framework `digest`, never stack traces or file paths).

---

## 4. STRIDE Threat Matrix

| Threat | Target / Attack Vector | Implemented Mitigation |
|---|---|---|
| **Spoofing** | Stolen/guessed cookie, forged session token, cross-site form submit | CSPRNG `__Host-session` hashed with SHA-256 in PostgreSQL; `SameSite=Lax`, `HttpOnly`, `Secure`; `assertValidSameOriginCsrf` checks exact `Origin`/`Referer` + `Sec-Fetch-Site` on mutating endpoints; strict non-wildcard CORS rejects cross-origin preflights (`403 CORS_ORIGIN_REJECTED`) |
| **Tampering** | Path traversal on artifact download, forged HMAC download URL, malicious DSL code injection | Strict UUID check + DB ownership lookup + timing-safe HMAC verification bound to `ownerUserId`; path containment (`resolveContainmentPath`) prevents `..` escapes; deterministic DSL parser rejects arbitrary code / control characters / `system(...)` calls |
| **Repudiation** | Denying suspicious compile attempts, export access, or admin diagnostics views | PostgreSQL `compiler_audit_events` + structured stdout JSON logs correlated via `X-Request-Id` for workspace access, denials, session expiry, compilation, export, logout, rate limits, and cleanup |
| **Information Disclosure** | Leakage of `Enhanced_Compiler.html`, other users' artifacts (IDOR), stack traces, or host paths | `Enhanced_Compiler.html` removed from web-served routes; every policy/artifact query enforces `owner_user_id = auth.userId`; strict `Cache-Control: no-store`; redacted logger + safe Next.js error boundaries |
| **Denial of Service** | Repeated expensive compilations or artifact exports, uncleaned temp directories | PostgreSQL-backed `compiler_rate_limit_events` window limits (`20 / 900s` compiles, `30 / 900s` exports returning `429 RATE_LIMITED` + `Retry-After`) + per-user concurrency bound (`2`) + automated retention cleanup (`purgeStaleCompilerResources`) |
| **Elevation of Privilege** | Standard user accessing `/compiler/admin` or `/compiler/api/admin/diagnostics`, roleless user bypassing gates | Server-side `requireRole(auth, ['admin'])` in page and API layers; unrecognized/missing roles fail closed (`UNKNOWN_ROLE_DENIED` / `403 FORBIDDEN`); stale passkey sessions cannot mint/download C++ artifacts (`403 STEP_UP_REQUIRED`) |
