# Security Decisions (ADRs) — `apps/passkey-auth`

> **Status:** Technical Design Only  
> This document records the security architecture decisions, rationale, and rejected alternatives for `apps/passkey-auth`.

---

## ADR-01: Passkey-First, Passwordless-Only Authentication with Discoverable Credentials

- **Decision:** Every account is created with and authenticated by a discoverable FIDO2/WebAuthn passkey (`authenticatorSelection.residentKey = 'required'`, `requireResidentKey = true`, `userVerification = 'required'`). Passwords do not exist anywhere in the schema or UI.
- **Rationale:**
  - Discoverable credentials enable seamless passwordless sign-in (including browser Conditional UI autofill via `@simplewebauthn/browser` `startAuthentication({ useBrowserAutofill: true })`) without requiring the user to remember a separate credential ID.
  - Setting `userVerification = 'required'` ensures local hardware/OS verification (PIN or local biometric unlock) is enforced for every registration, sign-in, and step-up assertion (`requireUserVerification: true` on the server).
- **Rejected Alternative:** Non-discoverable credentials or password + passkey-as-2FA, which leave password-phishing and credential-stuffing attack surfaces open.

---

## ADR-02: Mandatory Production HTTPS and Exact `AUTH_ORIGIN` / `AUTH_RP_ID` Validation

- **Decision:** Both `AUTH_ORIGIN` and `AUTH_RP_ID` are mandatory Zod-validated boot environment variables. In `NODE_ENV=production`, `AUTH_ORIGIN` **must** use the `https://` scheme and contain no path, query, fragment, or trailing slash. Every WebAuthn ceremony passes `expectedOrigin: env.AUTH_ORIGIN` and `expectedRPID: env.AUTH_RP_ID` directly to `@simplewebauthn/server`, and every state-changing HTTP request (`POST`, `PATCH`, `DELETE`) validates the request `Origin` header against `env.AUTH_ORIGIN` exactly.
- **Rationale:**
  - WebAuthn's phishing resistance relies entirely on exact origin and RP ID binding. Dynamically reading `req.headers.host` or `X-Forwarded-Host` introduces host-header poisoning vulnerabilities.
  - WebAuthn browser APIs require a Secure Context (`https://` in production; `http://localhost` permitted solely in `development` / `test`).
- **Rejected Alternative:** Multi-origin allowlists inferred from request headers or permissive HTTP in production.

---

## ADR-03: Opaque Server-Side Sessions in PostgreSQL Over Client-Side JWTs

- **Decision:** Sessions use 256-bit CSPRNG opaque tokens stored in `HttpOnly`, `SameSite=Lax` cookies (`__Host-passkey_session` with `Secure` and `Path=/` in production; `passkey_session` on local HTTP dev). PostgreSQL stores only `SHA-256(token)` in `sessions.token_hash`.
- **Rationale:**
  - Instant, deterministic revocation (`logout`, `logout-all`, recovery redemption, compromised credential cleanup) without maintaining JWT blocklists or waiting for token expiry.
  - `HttpOnly` cookies cannot be read by JavaScript, eliminating `localStorage` / `sessionStorage` XSS token-exfiltration paths.
  - The `__Host-` cookie prefix in production prevents subdomain cookie-tossing and forces `Secure` + `Path=/`.
- **Rejected Alternative:** Storing JWTs in `localStorage` or stateless bearer JWTs that cannot be immediately invalidated server-side.

---

## ADR-04: Zero Biometric Data Collection

- **Decision:** `apps/passkey-auth` **never** collects, requests, processes, or stores biometric data. WebAuthn ceremonies request `attestation: 'none'` by default (`attestationType: 'none'`) and evaluate only cryptographic signatures and `UP` (User Present) / `UV` (User Verified) authenticator data flags.
- **Rationale:**
  - FIDO2/WebAuthn decouples local user verification (inside the Secure Enclave, TPM, or security key) from Relying Party cryptographic verification.
  - Avoiding raw attestation certificates by default minimizes device-fingerprinting PII while keeping full FIDO2 cryptographic assurance.
- **Rejected Alternative:** Custom camera/fingerprint capture or mandatory enterprise attestation checks for consumer/general passkey accounts.

---

## ADR-05: Prohibition of SMS and Email OTP Fallbacks

- **Decision:** SMS, voice, and email OTP/magic-link fallbacks are **explicitly banned** as authentication or recovery factors.
- **Rationale:**
  - Reintroducing SMS or email OTPs reduces account security to the weakest link (SIM swapping, SS7 interception, email account compromise, and real-time phishing of OTP codes), completely negating the phishing-resistant guarantee of passkeys.
- **Rejected Alternative:** "Email me a sign-in link" or SMS verification fallback when a user loses a device.

---

## ADR-06: High-Entropy Single-Use Recovery Codes + Mandatory Re-Enrollment & Fail-Closed Account Loss

- **Decision:**
  1. Each account receives **10 single-use recovery codes** (128-bit CSPRNG entropy each, Crockford Base32 formatted) upon account creation and upon authenticated regeneration.
  2. Codes are persisted exclusively as `HMAC-SHA256(RECOVERY_PEPPER, "${userId}:${canonicalCode}")` in PostgreSQL `recovery_codes` and shown once at generation time.
  3. Redeeming a recovery code **never** grants direct bypass access or a password; it atomically gates a `recovery_enroll` ceremony requiring creation of a **new discoverable passkey**, atomically marks the recovery code consumed (`used_at`), revokes all prior active sessions, and logs `RECOVERY_REDEEMED`.
  4. **Account-Loss Handling:** If a user loses **all** enrolled passkeys **and** has zero remaining recovery codes, self-serve recovery **fails closed** (access is denied with no fallback). In managed/organizational deployments, recovery requires an out-of-band verified administrative process; in standalone zero-trust deployments, the account remains unrecoverable.
- **Rationale:** Balances real-world device-loss resilience (10 offline codes + multi-passkey backup encouragement) against phishing and SIM-swap downgrade attacks.
- **Rejected Alternative:** Re-usable recovery codes, plaintext recovery codes in DB, or email-based account recovery.

---

## ADR-07: Credential Management, Step-Up Auth, Synced Passkeys & Last-Passkey Protection

- **Decision:**
  - High-privilege credential actions (`POST /api/credentials/register/*`, `DELETE /api/credentials/:credentialId`, `POST /api/recovery/codes/regenerate`) require a fresh WebAuthn assertion (`NOW() - sessions.auth_time <= 5 minutes`).
  - `DELETE /api/credentials/:credentialId` refuses deletion (`409 LAST_CREDENTIAL_PROTECTED`) when the user has only 1 active passkey left.
  - Synced passkeys (`device_type = 'multiDevice'`, `backed_up = true`) where authenticators report `counter = 0` are supported cleanly; if `storedCounter > 0` and `newCounter <= storedCounter`, login fails closed with `401 CREDENTIAL_COUNTER_ANOMALY` and an audit alert.
- **Rationale:** Prevents accidental self-lockout, defends against idle-session hijacking, and handles both hardware keys (YubiKey) and cloud-synced passkeys accurately.
- **Rejected Alternative:** Allowing deletion of the last passkey or rejecting all `counter === 0` assertions (which would break Apple/Google/1Password synced passkeys).

---

## ADR-08: PostgreSQL-Backed Rate Limiting, Atomic Challenges & Privacy-Preserving Audit Events

- **Decision:**
  - All sensitive endpoints enforce PostgreSQL-backed sliding-window / exponential-backoff rate limits (`rate_limits` table with atomic `INSERT ... ON CONFLICT DO UPDATE`).
  - WebAuthn challenges are short-lived (`120s`), ceremony-typed, and atomically consumed (`consumed_at IS NULL AND expires_at > NOW()`).
  - Security-relevant actions write structured append-only rows to `audit_events` using HMAC-pseudonymized client IPs (`AUDIT_HASH_KEY`) and strict allowlisted `metadata` (zero raw tokens, challenges, or secrets).
- **Rationale:** Works horizontally across multiple Next.js server instances without adding a separate Redis operational dependency in v1, while maintaining strict race-safety and privacy compliance.

---

## ADR-09: Isolation from `ON_PROJECT` Password-Policy Compiler

- **Decision:** `apps/passkey-auth` is built in an isolated `pnpm` workspace under `apps/passkey-auth/` with zero compile-time or runtime dependency on `src/` (C++ compiler), `resilient/` (Python pipeline), or `web/` (static HTML studio).
- **Rationale:** Preserves the university compiler-design project intact while giving the production WebAuthn service clean TypeScript/Next.js/PostgreSQL boundaries and strict security hygiene.
