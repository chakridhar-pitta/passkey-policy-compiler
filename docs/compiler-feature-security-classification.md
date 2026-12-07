# Compiler Feature Security Classification & Controls

This audit classifies every existing feature across `src/` (C++ Password-Policy Compiler), `resilient/` (Python resilient pipeline), and `web/` (`web/Enhanced_Compiler.html`) for the protected `/compiler/*` workspace (`apps/compiler-workspace/`).

> **Hard Isolation Rule:** `web/Enhanced_Compiler.html` remains an offline static HTML studio artifact and is **never** served directly as the authenticated `/compiler` portal. All original files in `src/`, `resilient/`, `web/`, `data/`, `tests/`, and `tools/` remain unchanged.

---

## 1. Classification Matrix

| Feature / Subsystem | Origin Source | Security Class | Protection & Execution Posture in `apps/compiler-workspace` |
| :--- | :--- | :--- | :--- |
| **Synthetic Password Rule Tester & Entropy Meter** | `web/Enhanced_Compiler.html` (`analyzePolicy` / tester tab) | **1. Safe client-only display** | Runs purely in client React state against user-selected synthetic test strings. Entered test candidates are **never** sent to server APIs, logs, or persisted in storage. |
| **Policy AST / Stage Breakdown & DFA State Inspector** | `web/Enhanced_Compiler.html` (Compiler/Logs visualizations), `src/automata.cpp` | **1. Safe client-only display** | Renders non-sensitive structural metadata (rule count, normalized constraints, deterministic finite automaton summary) without exposing secrets or host paths. |
| **Security Benchmark Reference Matrix (55 Sanitized Scenarios)** | `web/benchmark_scenarios.js`, `web/Enhanced_Compiler.html` (`exportBenchmarkCsv`) | **1. Safe client-only display** | Public non-secret reference scenarios rendered read-only inside the authenticated workspace. |
| **Protected Policy DSL Validation & Server Compilation** | `src/agent_attack_detector.cpp`, `src/agent_lexer.cpp`, `src/agent_parser.cpp`, `src/agent_semantic.cpp` | **2. Protected server action required** | Enforced via `requireAuthenticatedUser()` + `requireRole(['user', 'admin'])` + `assertValidSameOriginCsrf()`. Server validates max size (`16 KB`), printable ASCII character set, prompt-injection/shell metacharacter rejection, bounded timeouts, and per-user concurrency caps before synthesizing structured policy IR. |
| **User-Scoped Saved Policy Management (Create / List / View / Delete)** | New workspace capability (replaces unauthenticated `localStorage` blocklist persistence) | **2. Protected server action required** | Persisted server-side keyed strictly by `auth.userId`. Every read/write enforces owner match (`policy.ownerUserId === auth.userId`); cross-user queries fail with `403 FORBIDDEN` / `404`. |
| **Generated Validator Synthesis & Private Artifact Storage** | `src/agent_codegen.cpp` -> `generated_validator.cpp`, `generated_bloom_manifest.json` | **3. Sensitive artifact / export action** | Stored outside any static `public/` directory (`.compiler-private-storage/` with strict canonical path containment). Requires `requireAuthenticatedUser()` + owner check + safe audit logging (no policy contents or secrets in logs). |
| **Validator & Audit Report Downloads / Exports (`C++`, JSON, Markdown)** | `web/Enhanced_Compiler.html` (`downloadGeneratedCode`, `downloadReportJson`, `downloadReportMarkdown`) | **3. Sensitive artifact / export action** | Requires **fresh passkey verification** (`requireRecentPasskeyVerification()` <= 300s) before minting an HMAC-signed, time-limited download URL (`expires`, `sig`), checked again server-side with ownership + session validation on download. Responses force `Cache-Control: no-store, private` and `Content-Disposition: attachment`. |
| **Admin Policy Governance & System Security Diagnostics** | New workspace administrative surface | **2. Protected server action required** (`admin` role) | Guarded strictly by `requireRole(auth, ['admin'])` (default-deny for `'user'` or unknown roles, rendering accessible HTTP `403` Access Denied view). |
| **Native `g++` Binary Execution (`build_and_run.bat`, custom C++ compile)** | `build_and_run.bat`, `src/main.cpp` | **4. Feature needing future authorization design** | **Explicitly disabled in web UI.** Spawning `g++` on dynamically generated C++ requires dedicated ephemeral OS/container sandboxing (seccomp/rlimit/network-off worker) rather than executing inside the web server container. Code includes fixed-path non-shell allowlisted runner structure (`shell: false`) gated off until sandbox workers exist. |
| **Distributed Python Resilient Pipeline & Signed Releases (`cli.py`, `broker.py`, `worker.py`, `releaser.py`)** | `resilient/*.py`, `cli.py` | **4. Feature needing future authorization design** | **Explicitly disabled in web UI.** Executing multi-process Python workers writing `keys/<role>.key` / SQLite WAL ledgers requires separate isolated worker hosts, HSM/KMS release-signing custody, and dual-operator Gate-A/Gate-B/Gate-P role workflows before safe web exposure. |
| **Custom Breach Corpus Upload / Arbitrary `--dictionary` Filesystem Paths** | `src/main.cpp --dictionary / --breach-corpus`, `web/Enhanced_Compiler.html` custom blocklist | **4. Feature needing future authorization design** | **Explicitly disabled in web UI.** Arbitrary host filesystem flags are blocked; future user-supplied blocklists require isolated object-storage quarantine, size quotas, and malware/encoding validation. |

---

## 2. Enforcement Mapping in `apps/compiler-workspace`

- **Authentication & Role Boundary:** Handled exclusively by `@passkey-auth/auth-session` (`packages/auth-session/`). Anonymous visitors to `/compiler/*` redirect cleanly to `/auth/sign-in` via `buildSignInRedirectLocation()`.
- **No WebAuthn Duplication:** Zero `@simplewebauthn/*` code, passkey challenges, or login forms exist inside `apps/compiler-workspace/`.
- **CSRF & Cache Safety:** All state-changing `/compiler/api/**` handlers require `assertValidSameOriginCsrf()` (exact origin allowlist + JSON content type), and all sensitive JSON/download responses set `Cache-Control: no-store`.
- **Audit Redaction:** Security audit events log `{ eventType, outcome, actorUserId, resourceId, requestId, reasonCode }` without storing session tokens, HMAC signatures, passwords, or raw policy DSL payloads.
