# Threat Model — `apps/passkey-auth`

> **Status:** Technical Design Only  
> **Scope:** WebAuthn/FIDO2 Relying Party, Next.js App Router server, PostgreSQL data layer, opaque session management, recovery codes, and audit pipeline.

---

## 1. Protected Assets

| Asset ID | Asset | Security Objective | Impact if Compromised |
| :--- | :--- | :--- | :--- |
| **A1** | User Accounts (`users`) & Credential Public Keys (`passkeys`) | Integrity | Unauthorized passkey binding enables permanent account takeover. |
| **A2** | WebAuthn Ceremonies & Challenges (`webauthn_challenges`) | Confidentiality (unpredictability), Integrity, Single-Use | Challenge replay or fixation allows forged sign-ins or registration hijacking. |
| **A3** | Opaque Session Tokens & Cookies (`sessions`) | Confidentiality, Integrity | Session theft grants immediate access until expiry/revocation. |
| **A4** | Recovery Codes (`recovery_codes`) & `RECOVERY_PEPPER` | Confidentiality, Integrity, Single-Use | Forged or leaked recovery codes allow registering an attacker-controlled passkey. |
| **A5** | Audit Log (`audit_events`) & `AUDIT_HASH_KEY` | Integrity, Append-Only Confidentiality | Tampering hides intrusion traces; unredacted secrets/PII violate privacy. |
| **A6** | `AUTH_ORIGIN` & `AUTH_RP_ID` Configuration | Integrity | Misconfiguration or dynamic `Host` spoofing undermines WebAuthn phishing resistance. |

---

## 2. Threat Actors

- **T1 — Remote Phishing / AiTM Attacker:** Operates a look-alike domain or reverse-proxy phishing page (`evil-auth.example`), attempting to relay WebAuthn ceremonies or steal sessions.
- **T2 — Network / Replay Attacker:** Intercepts, replays, or races captured HTTP requests, challenges, or assertions.
- **T3 — Malicious Web Origin (XSS / CSRF):** Attempts cross-site state-changing requests (`POST`/`PATCH`/`DELETE`) from a third-party site or probes browser storage (`localStorage`) for credentials.
- **T4 — Credential-Stuffing / Automated Brute-Forcer:** Floods registration, login, and recovery endpoints to enumerate handles or guess recovery codes.
- **T5 — Compromised User Device / Stolen Unlocked Session:** Gains temporary physical or process access to an already-logged-in browser and attempts to delete passkeys, register rogue passkeys, or regenerate recovery codes.
- **T6 — Database Read-Only Leak / Insider:** Acquires a SQL snapshot of PostgreSQL tables (`sessions`, `recovery_codes`, `audit_events`, `passkeys`).

---

## 3. Threat & Mitigation Matrix

### 3.1 Adversary-in-the-Middle (AiTM) & Origin Spoofing (T1, T2)

- **Threat:** Attacker proxies the login UI on `login-attacker.com` or tampers with `Host` / `X-Forwarded-Host` headers to trick the server into verifying an assertion minted for a wrong origin or RP ID.
- **Mitigations:**
  1. Browser WebAuthn APIs bind `clientDataJSON.origin` and `authData.rpIdHash` cryptographically to the active tab's origin.
  2. Server **never** derives `expectedOrigin` or `expectedRPID` from request `Host` or `X-Forwarded-Host` headers. It strictly passes `env.AUTH_ORIGIN` and `env.AUTH_RP_ID` into `@simplewebauthn/server`.
  3. Production boot fails fast (`src/env.ts`) if `AUTH_ORIGIN` is not `https://` or if `AUTH_RP_ID` does not match `AUTH_ORIGIN`'s hostname/parent domain.
  4. Strict `Content-Security-Policy` (`frame-ancestors 'none'`) and `X-Frame-Options: DENY` block clickjacking/framing attacks.

### 3.2 Challenge Replay, Fixation, and Concurrent Race Conditions (T2)

- **Threat:** Attacker captures a valid WebAuthn assertion or registration response and replays it, or races two parallel `/verify` calls using the same challenge.
- **Mitigations:**
  1. Challenges are generated with 32 bytes from `crypto.randomBytes(32)` (256-bit CSPRNG) via `@simplewebauthn/server`.
  2. Every challenge has `ceremony_type` (`signup | login | add_credential | step_up | recovery_enroll`) and a strict `120s` TTL (`expires_at`).
  3. Verification routes execute an **atomic single-use update** inside PostgreSQL:
     `UPDATE webauthn_challenges SET consumed_at = NOW() WHERE id = $1 AND ceremony_type = $2 AND consumed_at IS NULL AND expires_at > NOW() RETURNING *`.
     If `0` rows are returned, verification aborts immediately before touching users or sessions.
  4. Ceremony type binding prevents cross-ceremony confusion (e.g., using a `login` challenge on `/api/credentials/register/verify`).

### 3.3 Session Hijacking, XSS Storage Theft, and CSRF (T3, T5, T6)

- **Threat:**
  - Attacker uses XSS or browser extensions to read `localStorage` tokens.
  - Attacker leaks `sessions` table from PostgreSQL and impersonates users.
  - Malicious third-party site triggers `POST /api/credentials/register/options` or `DELETE /api/credentials/:id` via CSRF.
- **Mitigations:**
  1. **Zero `localStorage` / `sessionStorage` tokens:** Session tokens exist only in `HttpOnly` cookies (`__Host-passkey_session` in production HTTPS, preventing subdomain cookie tossing and requiring `Secure` + `Path=/` + no `Domain` attribute).
  2. **Hashed at rest:** Only `SHA-256(rawToken)` is stored in `sessions.token_hash`; a read-only database dump cannot replay active sessions.
  3. **Multi-layer CSRF protection on all state-changing endpoints (`POST`, `PATCH`, `DELETE`):**
     - `SameSite=Lax` cookie attribute blocks cross-site `POST`/`DELETE` cookie transmission from standard forms/scripts.
     - Server middleware verifies `Origin` header matches `AUTH_ORIGIN` exactly (when present) and rejects cross-site `Sec-Fetch-Site: cross-site` requests.
     - `Content-Type: application/json` required and validated.
  4. **Step-Up Authentication (`auth_time`):** High-impact mutations (adding a passkey, deleting a passkey, regenerating recovery codes) require `NOW() - sessions.auth_time <= 5 minutes`, stopping opportunistic attackers holding an idle unlocked session.

### 3.4 Credential Cloning & Synced Passkey Anomalies (T2)

- **Threat:** A hardware authenticator's private key is cloned, causing `signCount` to diverge, or a synced cloud passkey (`multiDevice`) reports `signCount = 0` on every use.
- **Mitigations:**
  1. `@simplewebauthn/server` checks `counter`:
     - If stored `passkeys.counter === 0` and authenticator continues reporting `0` (standard for synced/multi-device passkeys like iCloud Keychain / Google Password Manager), authentication succeeds normally and `last_used_at` updates.
     - If stored `passkeys.counter > 0` and returned `newCounter <= passkeys.counter`, the server **rejects** the assertion (`401 CREDENTIAL_COUNTER_ANOMALY`), emits a high-severity `PASSKEY_COUNTER_ANOMALY` audit event, and keeps the session unissued until the user reviews or revokes the credential.
  2. `device_type` (`singleDevice` vs `multiDevice`) and `backed_up` flags are persisted and surfaced in credential management UI so users know whether a key is hardware-bound or cloud-synced.

### 3.5 Account Enumeration & Registration Squatting (T4)

- **Threat:**
  - Attacker probes `POST /api/auth/login/options { handle }` or `POST /api/auth/register/options { handle }` to harvest registered handles.
  - Attacker calls `register/options` for victim handles without finishing attestation to lock them out.
- **Mitigations:**
  1. **No pre-persisted user rows:** `users` rows are inserted **only** after `verifyRegistrationResponse()` succeeds inside `POST /api/auth/register/verify`. Uncompleted `webauthn_challenges` never block a handle from being legitimately registered.
  2. **Discoverable-first sign-in:** `POST /api/auth/login/options` defaults to `allowCredentials: []` (discoverable / Conditional UI), leaking zero account information. When a `handle` is supplied and not found, the server still returns a syntactically valid dummy `PublicKeyCredentialRequestOptionsJSON` (or uniform latency/error) on login so existence cannot be trivially oracle-queried, combined with strict per-IP rate limiting.
  3. **Recovery endpoint anti-enumeration:** `POST /api/recovery/redeem/options` returns identical `401 RECOVERY_INVALID` timing-equalized responses whether the `handle` does not exist, has no remaining codes, or the code does not match.

### 3.6 Recovery-Code Brute Force & Database Exposure (T4, T6)

- **Threat:** Attacker attempts to guess recovery codes or cracks leaked `recovery_codes` hashes from a DB dump.
- **Mitigations:**
  1. Each code contains **128 bits** of CSPRNG entropy ($2^{128}$ search space), making online and offline guessing computationally infeasible.
  2. Stored as `HMAC-SHA256(RECOVERY_PEPPER, "${userId}:${canonicalCode}")` and compared via `crypto.timingSafeEqual`. Without `RECOVERY_PEPPER` (held solely in server environment secrets), a PostgreSQL dump cannot verify candidate codes.
  3. Strict rate limiting on `/api/recovery/redeem/*`: max **5 attempts per IP per 15 min** and **5 failed attempts per target handle per hour** with exponential backoff.
  4. Atomic single-use consumption (`WHERE id = $1 AND used_at IS NULL`) guarantees a recovery code cannot be redeemed twice concurrently.
  5. Redeeming a recovery code does **not** bypass passkeys: it strictly gates enrollment of a **new discoverable passkey**, and on success invalidates all existing sessions (`sessions.revoked_at = NOW()`).

### 3.7 Account Lockout & Downgrade Risks (T5)

- **Threat:**
  - User deletes their only passkey while logged in and permanently locks themselves out.
  - Support or recovery flows fall back to SMS/email OTP, reintroducing SIM-swap and phishing vulnerabilities.
- **Mitigations:**
  1. `DELETE /api/credentials/:credentialId` enforces **last-credential protection**: refuses deletion (`409 LAST_CREDENTIAL_PROTECTED`) when `activePasskeyCount <= 1`. Users must enroll a backup passkey before revoking an existing sole credential.
  2. **Fail-closed account-loss policy:** Zero SMS/email OTP or password fallback paths exist anywhere in the codebase. Total loss of all passkeys and all recovery codes requires explicit out-of-band administrative verification (or permanent lock for zero-trust self-serve accounts).

### 3.8 Privacy, Biometric & Audit Log Leakage (T6)

- **Threat:** Logs or DB tables accidentally capture raw session tokens, recovery codes, WebAuthn private material, or sensitive PII/biometric claims.
- **Mitigations:**
  1. WebAuthn never transmits biometric templates; server enforces `attestationType: 'none'` (privacy-preserving by default, no unnecessary device certificate PII).
  2. `audit_events` stores HMAC-pseudonymized IP addresses (`HMAC-SHA256(AUDIT_HASH_KEY, clientIp)`) rather than raw IPs, and validates `metadata` against a strict Zod schema that forbids tokens, challenges, and raw user inputs.
  3. Structured error handler strips stack traces and internal SQL errors from HTTP responses in `NODE_ENV=production`.
