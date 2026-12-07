# PROJECT_BRIEF — Password Policy Compiler & Passkey Auth Platform

> **Scope:** Read-only architectural brief of `ON_PROJECT`. Signatures and short summaries only; no secrets included. Items not directly observable in workspace files are marked `UNSURE`.

---

## 1. OVERVIEW

`ON_PROJECT` combines **four** distinct but related subsystems around password-policy compilation and passwordless authentication:

1. **C++14 8-Agent Password Policy Compiler (`src/`)** — Compiles Policy DSL 2.0 rules into a hardened standalone C++ password validator (`generated_validator.cpp`) and Bloom-filter manifest (`generated_bloom_manifest.json`) using an 8-agent O-A-D-A-V (Observe–Analyze–Decide–Act–Verify) pipeline, Dual Security Gates, Hopcroft-minimized DFA automata, a 64-bit FNV-1a + MurmurMix static Bloom filter over 3,000 curated weak passwords, Leetspeak normalization, and Shannon entropy scoring.
2. **Python Zero-Trust Resilient Pipeline (`resilient/`, `cli.py`, `demo_faults.py`)** — Orchestrates `policy_compiler --stage ...` as isolated single-stage worker processes backed by a SQLite WAL ledger with an append-only SHA-256 event hash chain, HMAC-SHA256 role keys/envelopes, 3-gate intake consensus (`Gate-A`, `Gate-B`, `Gate-P`), lease-expiry watchdog recovery, and signed release verification.
3. **Static HTML Web Compiler Studio (`web/Enhanced_Compiler.html`)** — Zero-backend client-side visual compiler, manual password validation lab, SVG DFA visualizer, diagnostics inspector, and 55-scenario benchmark runner (`web/benchmark_scenarios.js`).
4. **Passkey-Authenticated Compiler Web Platform (`apps/passkey-auth`, `apps/compiler-workspace`, `packages/auth-session`, `docker-compose.local.yml`)** — A 4-container Docker stack behind Caddy TLS (`https://app.localtest.me`) providing passwordless WebAuthn/FIDO2 passkey auth, one-time recovery codes, opaque PostgreSQL sessions (`__Host-session`), and a server-protected `/compiler` workspace that compiles a strict TypeScript Policy DSL (`key = value`) into private `.cpp` artifacts gated by fresh passkey verification for downloads.

### Tech Stack & Versions

| Subsystem | Technologies & Exact Versions (from manifests / Dockerfiles) |
| :--- | :--- |
| **Passkey Auth (`apps/passkey-auth`)** | Next.js `16.5.0`, React `19.3.1`, TypeScript `^5.9.3`, `@simplewebauthn/server` `^14.1.0`, `@simplewebauthn/browser` `^14.0.0`, Drizzle ORM `^0.45.4`, `drizzle-kit` `^0.31.11`, `pg` `^8.23.1`, `zod` `^4.6.7`, `@electric-sql/pglite` `^0.6.1` (dev/test), Playwright `^1.65.2`, Node `>=22.0.0` (`node:22-alpine`), pnpm `10.34.9` |
| **Compiler Workspace (`apps/compiler-workspace`)** | Next.js `16.5.0`, React `19.3.1`, TypeScript `^5.9.3`, `@passkey-auth/auth-session` `0.1.0`, `pg` `^8.23.1`, `zod` `^4.6.7`, `@electric-sql/pglite` `^0.6.1` (test), Playwright `^1.65.2`, Node `>=22.0.0` (`node:24-alpine` in Docker), pnpm `10.34.9` |
| **Shared Auth Package (`packages/auth-session`)** | TypeScript (`^5.9.3` via app `node_modules`), Node `>=22.0.0` (`node:crypto` SHA-256, Fetch Metadata/Origin CSRF, RBAC, redirect sanitizer) |
| **Infrastructure / Proxy** | PostgreSQL `17-alpine`, Caddy `2.9-alpine` |
| **C++ Core Compiler (`src/`)** | C++14 (`g++ -std=c++14 -O2`; `.clangd` targets MinGW GCC 6.3.0; `README.md` also mentions C++20 in tree note), standard library only |
| **Python Resilient Pipeline (`resilient/`)** | Python 3 stdlib (`sqlite3` WAL, `hmac`, `hashlib`, `subprocess`, `argparse`, `unittest`) — exact installed Python patch version `UNSURE` (audit notes `.pyc` bytecode `cpython-314`) |
| **Static Web Studio (`web/`)** | Vanilla HTML5 / CSS3 / ES6+ JavaScript + inline SVG + `localStorage` (`policy_compiler_custom_blocklist`) |

---

## 2. DOCKER

The unified local production-like stack is defined in `docker-compose.local.yml` (4 services, 2 networks, 4 named volumes). *(Note: `apps/passkey-auth/docker-compose.yml` and `apps/passkey-auth/docker-compose.prod.yml` also exist for standalone `passkey-auth` deployment.)*

### Container Inventory (`docker-compose.local.yml`)

| # | Container Name | Service / Image / Dockerfile | Base Image | Ports | Env Vars (names only) | Volumes / Mounts | `depends_on` | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `ppc-local-postgres` | `postgres` / `postgres:17-alpine` (`pull_policy: if_not_present`, no Dockerfile) | `postgres:17-alpine` | `5432` internal only (not published to host) | `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | `local_postgres_data:/var/lib/postgresql/data` | None | Shared PostgreSQL 17 relational store for auth, sessions, audit logs, rate limits, roles, policies, and artifact metadata. |
| 2 | `ppc-local-passkey-auth` | `passkey-auth` / `passkey-auth:latest` (`pull_policy: never`), built by `apps/passkey-auth/Dockerfile` | `node:22-alpine` | `3000` (`expose: ['3000']`, internal only) | `NODE_ENV`, `AUTH_ORIGIN`, `AUTH_ALLOWED_ORIGINS`, `AUTH_RP_ID`, `AUTH_RP_NAME`, `DATABASE_URL`, `RECOVERY_PEPPER`, `AUDIT_HASH_KEY`, `TRUSTED_PROXY_COUNT`, `SESSION_IDLE_TTL_SECONDS`, `SESSION_ABSOLUTE_TTL_SECONDS`, `RUN_MIGRATIONS` *(plus Dockerfile `NEXT_TELEMETRY_DISABLED`, `PORT`, `HOSTNAME`)* | `tmpfs /tmp:size=64M,noexec,nosuid` (`read_only: true`) | `postgres` (`service_healthy`) | WebAuthn/FIDO2 Relying Party server, registration/login/step-up/recovery APIs, opaque session issuer, account UI; runs `node src/db/migrate.mjs` on start via `apps/passkey-auth/docker/entrypoint.sh`. |
| 3 | `ppc-local-compiler-workspace` | `compiler-workspace` / `passkey-compiler-workspace:latest` (`pull_policy: never`), built by `apps/compiler-workspace/Dockerfile` | `node:24-alpine` | `3001` (`expose: ['3001']`, internal only) | `NODE_ENV`, `AUTH_ORIGIN`, `AUTH_ALLOWED_ORIGINS`, `DATABASE_URL`, `ARTIFACT_SIGNING_SECRET`, `AUDIT_HASH_KEY`, `COMPILER_STORAGE_DIR`, `SESSION_IDLE_TTL_SECONDS`, `SESSION_ABSOLUTE_TTL_SECONDS`, `RECENT_PASSKEY_MAX_AGE_SECONDS` *(plus Dockerfile `NEXT_TELEMETRY_DISABLED`, `PORT`, `HOSTNAME`)* | `local_compiler_artifacts:/var/lib/compiler-artifacts`, `tmpfs /tmp:size=64M,noexec,nosuid` (`read_only: true`) | `postgres` (`service_healthy`), `passkey-auth` (`service_healthy`) | Server-protected `/compiler` UI & `/compiler/api/*`; validates `__Host-session` in Postgres via `@passkey-auth/auth-session` and writes private `.cpp` validator artifacts to volume. |
| 4 | `ppc-local-caddy` | `caddy` / `caddy:2.9-alpine` (`pull_policy: if_not_present`, no Dockerfile) | `caddy:2.9-alpine` | Host-mapped `80:80`, `443:443` (plus `2019` local healthcheck) | None in compose (`app.localtest.me` configured in `docker/Caddyfile.local`) | `./docker/Caddyfile.local:/etc/caddy/Caddyfile:ro`, `local_caddy_data:/data`, `local_caddy_config:/config` | `passkey-auth` (`service_healthy`), `compiler-workspace` (`service_healthy`) | Single-origin TLS reverse proxy (`tls internal` for `app.localtest.me`) routing `/compiler*` to `:3001` and `/auth/*`, `/`, `/api/*` to `:3000`. |

### `docker-compose.local.yml` Structure

- **Networks:**
  - `internal` (`internal: true`) — connects `postgres`, `passkey-auth`, `compiler-workspace` (no outbound/host access).
  - `proxy` — connects `caddy`, `passkey-auth`, `compiler-workspace`.
- **Volumes:** `local_postgres_data`, `local_compiler_artifacts`, `local_caddy_data`, `local_caddy_config`.
- **Container Hardening:** `passkey-auth` and `compiler-workspace` run as non-root `nextjs` (UID/GID `1001`), `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`. `caddy` uses `cap_drop: [ALL]` + `cap_add: [NET_BIND_SERVICE]`.
- **Healthchecks:**
  - `postgres`: `pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}"`
  - `passkey-auth`: `node -e "fetch('http://127.0.0.1:3000/api/ready')..."`
  - `compiler-workspace`: `node -e "fetch('http://127.0.0.1:3001/compiler/api/health')..."`
  - `caddy`: `wget -q --spider http://127.0.0.1:2019/config/`

### Exact Build & Run Commands (from repo root `ON_PROJECT/`)

```powershell
# 1. Populate gitignored .env.local from .env.example (set AUTH_ORIGIN=https://app.localtest.me, AUTH_RP_ID=app.localtest.me, etc.)
Copy-Item .env.example .env.local

# 2. Build both application images (pull_policy: never in docker-compose.local.yml requires prebuilding)
docker build -f apps/passkey-auth/Dockerfile -t passkey-auth:latest apps/passkey-auth
docker build -f apps/compiler-workspace/Dockerfile -t passkey-compiler-workspace:latest .

# 3. Start the 4-container stack
docker compose -f docker-compose.local.yml --env-file .env.local up -d

# 4. Inspect health / logs / stop
docker compose -f docker-compose.local.yml ps
docker compose -f docker-compose.local.yml logs -f
docker compose -f docker-compose.local.yml down
```

---

## 3. INTEGRATION MAP

### How `passkey-auth` Connects to the Password Policy Compiler

1. **Reverse-Proxy Single-Origin Boundary (`docker/Caddyfile.local`):**
   - Browsers talk **only** to `https://app.localtest.me` (Caddy `:443`).
   - `/compiler*` and `/_next/*` (when `Referer` matches `*app.localtest.me/compiler*`) proxy to `http://compiler-workspace:3001`.
   - `/auth/sign-in` rewrites to `/signin`, `/auth/account` rewrites to `/account`, `/auth/*` strips `/auth`, and `/`, `/api/*`, `/register`, `/signin`, `/account`, `/recover` proxy to `http://passkey-auth:3000`.
2. **Zero Direct HTTP Calls Between Containers:** `passkey-auth` and `compiler-workspace` **never** call each other over HTTP.
3. **Shared PostgreSQL Database & Cookie Boundary:**
   - `passkey-auth` issues a 256-bit CSPRNG token in `Set-Cookie: __Host-session=<token>; Path=/; HttpOnly; SameSite=Lax; Secure` (no `Domain` attribute) and stores `SHA-256(token)` in `opaque_sessions`.
   - `compiler-workspace` embeds `@passkey-auth/auth-session` (`packages/auth-session`), extracts `__Host-session`, hashes it with SHA-256, and queries PostgreSQL (`opaque_sessions` JOIN `users` LEFT JOIN `compiler_user_roles`) via `compilerSessionStore` (`apps/compiler-workspace/src/db/session-store.ts`).
   - **Browser Redirect & Step-Up Loop:** Unauthenticated `/compiler*` requests redirect to `/auth/sign-in?returnTo=%2Fcompiler`. Exporting a `.cpp` artifact requires `now - auth_time <= RECENT_PASSKEY_MAX_AGE_SECONDS` (default `300s`); if stale (`403 STEP_UP_REQUIRED`), UI links to `/auth/account` where `passkey-auth` executes `POST /api/auth/step-up/verify` and updates `opaque_sessions.auth_time = NOW()` (rotating the session token).
4. **Shared Volumes:** None between `passkey-auth` and `compiler-workspace`. `local_compiler_artifacts` (`/var/lib/compiler-artifacts`) is mounted **only** in `compiler-workspace`; `local_postgres_data` is mounted **only** in `postgres`.
5. **Disconnect vs. C++ Compiler (`src/`) & Python Pipeline (`resilient/`):**
   - `compiler-workspace` does **not** invoke `policy_compiler` (`src/`) or `resilient/cli.py` in production. Instead, `compileAndSaveUserPolicy()` calls TypeScript `compilePolicyDslStrict()` (`apps/compiler-workspace/src/lib/compiler/policy-dsl.ts`).
   - `native-runner.ts` (`runFixedStageBinary`) exists and is unit-tested for `policy_compiler --stage <guard|lex|parse|semantic>`, but is not wired into `compiler-service.ts`, and `apps/compiler-workspace/Dockerfile` does not compile or copy `policy_compiler`.

### ASCII Architecture Diagram

```text
  Browser (https://app.localtest.me)
     │  Cookie: __Host-session=<opaque_token>
     ▼
┌──────────────────────────────────────────────────────────────────────┐
│ ppc-local-caddy (caddy:2.9-alpine, ports 80/443, tls internal)       │
├──────────────────────────────────┬───────────────────────────────────┤
│ /, /api/*, /signin, /account,    │ /compiler*, /_next/* (Referer     │
│ /auth/sign-in -> /signin,        │ *app.localtest.me/compiler*)      │
│ /auth/account -> /account        │                                   │
└────────────────┬─────────────────┴─────────────────┬─────────────────┘
                 │ proxy network (:3000)             │ proxy network (:3001)
                 ▼                                   ▼
┌─────────────────────────────────┐ ┌──────────────────────────────────┐
│ ppc-local-passkey-auth          │ │ ppc-local-compiler-workspace     │
│ (Next.js 16 + @simplewebauthn)  │ │ (Next.js 16 + @passkey-auth/     │
│ - WebAuthn ceremonies           │ │  auth-session)                   │
│ - Issues __Host-session cookie  │ │ - Validates __Host-session in DB │
│ - Runs Drizzle migrations       │ │ - Strict TS DSL -> .cpp artifact │
│ - Zero compiler code            │ │ - Zero WebAuthn crypto           │
└────────────────┬────────────────┘ └───────────┬──────────┬───────────┘
                 │ internal network             │          │
                 ▼                              ▼          ▼
┌─────────────────────────────────────────────────┐  ┌─────────────────────────┐
│ ppc-local-postgres (postgres:17-alpine :5432)   │  │ local_compiler_artifacts│
│ - passkey-auth tables: users, webauthn_*,       │  │ /var/lib/compiler-      │
│   opaque_sessions, recovery_codes, audit_events,│  │ artifacts/<uid>/<id>.cpp│
│   rate_limit_events, compiler_user_roles        │  └─────────────────────────┘
│ - compiler tables: compiler_policies,           │
│   compiler_artifacts, compiler_audit_events,    │  [OFFLINE / NOT WIRED TO WEB]
│   compiler_rate_limit_events                    │  - C++ policy_compiler (src/)
└─────────────────────────────────────────────────┘  - Python resilient/ pipeline
```

### Shared Database Tables (PostgreSQL 17)

- **Managed by `apps/passkey-auth/drizzle/` (`0000_smart_wiccan.sql`, `0001_compiler_user_roles.sql`):**
  `users`, `webauthn_credentials`, `recovery_codes`, `webauthn_challenges`, `opaque_sessions`, `audit_events`, `rate_limit_events`, `compiler_user_roles`.
- **Managed idempotently by `apps/compiler-workspace/src/db/index.ts` (`COMPILER_WORKSPACE_DDL`):**
  `compiler_user_roles` (`IF NOT EXISTS`), `compiler_policies`, `compiler_artifacts`, `compiler_audit_events`, `compiler_rate_limit_events`.

### HTTP API Endpoints

#### `apps/passkey-auth` (`/api/*`)

| Method | Path | Auth / Guards | Request Shape (JSON / Query) | Response Shape (Success) |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | None | `200`: `{ status, service, rpId, checks: { env, database }, timestamp }` (`503` if degraded) |
| `GET` | `/api/ready` | Public | None | `200`: `{ status: 'ready', service, checks: { env, database, schema }, timestamp }` (`503` if not ready) |
| `POST` | `/api/auth/register/options` | Public + Origin/CSRF | `{ email, displayName }` | `200`: `{ challengeId, options }` |
| `POST` | `/api/auth/register/verify` | Public + Origin/CSRF | `{ challengeId, friendlyName?, response }` | `201` (no session cookie): `{ registered: true, user: { id, email, displayName }, credential }` |
| `POST` | `/api/auth/login/options` | Public + Origin/CSRF + RateLimit | `{ email? }` (empty `{}` = usernameless) | `200`: `{ challengeId, options }` |
| `POST` | `/api/auth/login/verify` | Public + Origin/CSRF + RateLimit | `{ challengeId, response }` | `200` + `Set-Cookie`: `{ authenticated: true, user, session: { id, authTime, expiresAt, absoluteExpiresAt } }` |
| `GET` | `/api/auth/session` | Session cookie | None | `200` + sliding `Set-Cookie`: `{ authenticated, user, session: { ..., stepUpValid } }` |
| `POST` | `/api/auth/logout` | Origin/CSRF + optional cookie | None | `200` + clear cookie: `{ ok: true }` |
| `POST` | `/api/auth/logout-all` | Session + Step-Up + Origin/CSRF | Optional `{}` | `200`: `{ ok: true, revokedCount }` |
| `POST` | `/api/auth/step-up/options` | Session + Origin/CSRF | Optional `{}` | `200`: `{ challengeId, options }` |
| `POST` | `/api/auth/step-up/verify` | Session + Origin/CSRF | `{ challengeId, response }` | `200` + rotated `Set-Cookie`: `{ verified, session: { ..., stepUpValid: true } }` |
| `GET` | `/api/credentials` | Session | None | `200`: `{ credentials: SafeCredentialSummary[] }` |
| `POST` | `/api/credentials/register/options` | Session + Step-Up + Origin/CSRF | `{ friendlyName? }` | `200`: `{ challengeId, options }` |
| `POST` | `/api/credentials/register/verify` | Session + Step-Up + Origin/CSRF | `{ challengeId, friendlyName?, response }` | `201`: `{ credential }` |
| `PATCH` | `/api/credentials/[id]` | Session + Origin/CSRF | `{ friendlyName }` | `200`: `{ credential }` |
| `DELETE` | `/api/credentials/[id]` | Session + Step-Up + Origin/CSRF | None | `200`: `{ ok: true, remainingPasskeys }` (`409` if last passkey & no recovery codes) |
| `GET` | `/api/recovery/codes/status` | Session | None | `200`: `{ remainingCount, batchVersion, lastGeneratedAt }` |
| `POST` | `/api/recovery/codes/regenerate` | Session + Step-Up + Origin/CSRF | Optional `{}` | `201`: `{ batchVersion, codes: string[10], remainingCount, generatedAt }` |
| `POST` | `/api/recovery/redeem/options` | Public + Origin/CSRF + RateLimit | `{ email, recoveryCode }` | `200`: `{ challengeId, options }` |
| `POST` | `/api/recovery/redeem/verify` | Public + Origin/CSRF + RateLimit | `{ challengeId, friendlyName?, response }` | `200` + `Set-Cookie`: `{ user, credential, remainingRecoveryCodes, revokedSessionsCount, session }` |
| `GET` | `/api/audit/events` | Session | Query `?limit=1..50` (default `25`) | `200`: `{ events: SafeAuditEventSummary[] }` |

#### `apps/compiler-workspace` (`/compiler/api/*`)

| Method | Path | Auth / Guards | Request Shape | Response Shape (Success) |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/compiler/api/health` | Public | None | `200`: `{ status: 'ok', service: 'compiler-workspace', checks: { env, database }, timestamp }` |
| `GET` | `/compiler/api/policies` | Session + Role (`user`/`admin`) | None | `200`: `{ policies: SavedPolicyRecord[], auditEvents: SafeCompilerAuditRow[] }` |
| `POST` | `/compiler/api/compile` | Session + Role (`user`/`admin`) + CSRF + RateLimit (`20/900s`, max 2 concurrent) | `{ name, dslSource }` | `201`: `{ policy, ir: CompiledPolicyIr, artifact: { id, cppSizeBytes, sha256Hex } }` |
| `POST` | `/compiler/api/artifacts/[id]/export-link` | Session + Role + Step-Up (`<=300s`) + CSRF + Owner + RateLimit (`30/900s`) | Optional `{}` | `200`: `{ downloadUrl: '/compiler/api/artifacts/<id>/download?expires=...&sig=...', expiresAt }` (120s HMAC TTL) |
| `GET` | `/compiler/api/artifacts/[id]/download` | Session + Role + Step-Up + Owner + HMAC sig (`?expires=&sig=`) + RateLimit | Query `expires`, `sig` | `200` (`text/x-c++src`): attachment `validator-<8hex>.cpp` + `X-Artifact-SHA256` |
| `GET` | `/compiler/api/admin/diagnostics` | Session + Role (`admin` only) | None | `200`: `{ totalPolicies, totalArtifacts, blockedSecurityEvents, recentEvents }` |
| `POST` | `/compiler/api/logout` | Same-origin CSRF (`__Host-session` optional) | None | `200` + clear `__Host-session` (`Max-Age=0`) + revokes DB session: `{ ok: true }` |

---

## 4. FOLDER TREE

Max depth 3 (ignoring `node_modules`, `.git`, `.next`, `dist`, `build`, `__pycache__`, `.cache`, `test-results`).

```text
ON_PROJECT/                                # Root monorepo & compiler workspace
├── .clangd                                # Clangd MinGW GCC header/target flags
├── .dockerignore                          # Docker build context exclusions
├── .env.example                           # Root Docker Compose env variable contract (no values)
├── .env.local                             # Gitignored local runtime secrets (not read)
├── .gitignore                             # Git ignore patterns for C++, Python, Node, secrets, DBs
├── .vscode/                               # Local VS Code C/C++ & clangd configuration
├── build_and_run.bat                      # Compiles src/*.cpp -> policy_compiler.exe & runs tests/policy_dsl2.txt
├── cli.bat                                # Windows batch wrapper calling cli.py
├── cli.py                                 # Root CLI entry point delegating to resilient.cli.main()
├── demo_faults.py                         # 5-scenario multi-process fault-injection benchmark for resilient pipeline
├── docker-compose.local.yml               # 4-container local HTTPS stack (postgres, passkey-auth, compiler-workspace, caddy)
├── generate_100_tests.py                  # Generator script producing test_cases_100.json
├── generated_bloom_manifest.json          # Bloom filter manifest emitted by running C++ compiler
├── README.md                              # C++ compiler, resilient pipeline & web studio documentation
├── test_cases_100.json                    # 100 generated password-policy test cases
├── apps/                                  # Deployable Next.js web applications
│   ├── compiler-workspace/                # Protected /compiler/* Next.js app (port 3001)
│   │   ├── Dockerfile                     # Multi-stage node:24-alpine build (root context)
│   │   ├── e2e/                           # Playwright spec & PGlite/Postgres seed-and-serve helper
│   │   ├── src/                           # App Router pages, API routes, DB store, DSL compiler & unit tests
│   │   └── *.json/.ts/.mjs/.yaml/.example # Configs (package.json, next.config.ts, playwright.config.ts, .env.example)
│   └── passkey-auth/                      # WebAuthn/FIDO2 passkey authentication Next.js app (port 3000)
│       ├── Dockerfile                     # Multi-stage node:22-alpine standalone build + migrator
│       ├── docker/                        # Container entrypoint.sh & standalone Caddyfile.example
│       ├── docker-compose*.yml            # Standalone passkey-auth compose definitions (dev & prod)
│       ├── docs/                          # Auth architecture, threat model, API contract & deployment docs
│       ├── drizzle/                       # Additive PostgreSQL SQL migrations (0000, 0001) & metadata
│       ├── e2e/                           # Playwright virtual-authenticator passkey & account security specs
│       ├── src/                           # App Router UI, /api/* routes, Drizzle schema, WebAuthn services & tests
│       └── *.json/.ts/.mjs/.yaml/.example # Configs (package.json, drizzle.config.ts, next.config.ts, .env.example)
├── data/                                  # Weak-password datasets & dictionaries for C++ Bloom filter
│   ├── breach_corpus.txt                  # Consolidated 3,000-entry deduplicated weak-password list
│   ├── dictionary.txt                     # Small baseline dictionary wordlist
│   └── datasets/                          # 7 categorized weak-password .txt files + dataset_manifest.json
├── docker/                                # Root Docker reverse-proxy configuration
│   └── Caddyfile.local                    # Caddy TLS (app.localtest.me) routing /compiler* and /auth/*
├── docs/                                  # Integration architecture, security contracts, audit & screenshots
│   └── images/                            # Architecture diagrams, NITW crest & 7 UI screenshots
├── packages/                              # Shared internal workspace packages
│   └── auth-session/                      # @passkey-auth/auth-session server-only session/CSRF/RBAC boundary
│       ├── src/                           # cookie.ts, session.ts, csrf.ts, redirect.ts, types.ts, tests/
│       └── *.json/.mjs                    # package.json, tsconfig*.json, eslint.config.mjs
├── resilient/                             # Zero-trust Python distributed compilation pipeline
│   ├── __init__.py                        # Package marker
│   ├── broker.py                          # Deterministic broker: atomic leases, watchdog, transitions
│   ├── cli.py                             # CLI commands: init, submit, status, approve, isolate, verify
│   ├── coordinator.py                     # Agent 0 intake coordinator (zero approval authority)
│   ├── envelope.py                        # HMAC-SHA256 role keys & signed task/result/gate envelopes
│   ├── gates.py                           # Multi-gate intake consensus (Gate-A, Gate-B allowlist, Gate-P)
│   ├── ledger.py                          # SQLite WAL ledger & SHA-256 append-only event hash chain
│   ├── README.md                          # Resilient architecture & fault-tolerance documentation
│   └── releaser.py                        # Chain/hash verifier & signed release packager
│   └── worker.py                          # Isolated role-based worker invoking policy_compiler --stage
├── src/                                   # C++14 8-agent Password Policy Compiler source
│   ├── main.cpp                           # CLI entry point, --stage JSON mode, --simulate-attacks, interactive lab
│   ├── agentic_orchestrator.{h,cpp}       # Coordinates Agent 0–7 O-A-D-A-V pipeline & telemetry
│   ├── agent_*.{h,cpp}                    # Agent 0–7 implementations (guard, lexer, parser, semantic, ir, codegen, validation, audit)
│   ├── automata.{h,cpp}                   # Regex -> NFA -> DFA -> Hopcroft-minimized DFA engine
│   ├── bloom_filter.{h,cpp}               # 64-bit FNV-1a + MurmurMix static Bloom filter builder
│   ├── leetspeak.{h,cpp}                  # ASCII substitution normalizer
│   ├── neurosymbolic.{h,cpp}              # Shannon entropy & multi-factor security analyzer
│   ├── lexer/parser/semantic/ir/ast/token # Core compiler front-end/IR types & compatibility headers
│   └── codegen/diagnostics/ir_analyzer    # Compatibility wrappers & diagnostic helpers
├── tests/                                 # Policy DSL fixtures & integration test suites
│   ├── *.txt                              # 14 policy DSL fixtures (NIST, PCI-DSS, HIPAA, attack/repair cases)
│   ├── test_resilient.py                  # Python unittest suite for resilient ledger, gates & release
│   └── test_security_cases.cpp            # C++ Bloom filter & Leetspeak integration test suite
├── tools/                                 # Dataset curation & verification scripts
│   ├── generate_dataset_curation.py       # Generates data/datasets/*, data/breach_corpus.txt & web/dataset_bundle.js
│   └── verify_enhanced_features.py        # Regression checks on web/Enhanced_Compiler.html
└── web/                                   # Client-side static HTML Compiler Studio & verification tools
    ├── Enhanced_Compiler.html             # Single-page HTML/CSS/JS compiler studio (~516 KB)
    ├── benchmark_scenarios.js             # 55 security/resilience benchmark vectors for studio
    ├── dataset_bundle.js                  # JS array bundle of 3,000 weak passwords
    ├── generate_verification.py           # Generates test_compiler_verification.html from Enhanced_Compiler.html
    ├── nitw_crest_web.png                 # Web-optimized crest image
    ├── test_compiler_verification.html    # Generated HTML verification runner
    ├── test_suite_standalone.html         # Standalone Bloom filter & blocklist HTML test page
    └── verify_all_requirements.py         # Structural/syntactic check script for Enhanced_Compiler.html
```

### SUSPECTED UNUSED Files

- `apps/passkey-auth/src/components/ui/StatePreviewControls.tsx` — Component `StatePreviewControls` is defined and exported, but never imported anywhere in the repo.
- `apps/compiler-workspace/src/lib/compiler/native-runner.ts` — `runFixedStageBinary()` is only imported by `src/tests/compiler-security.test.ts`; never called by `compiler-service.ts` or any API route (and `COMPILER_BIN_PATH` in `src/env.ts` is validated but unused at runtime).
- `src/codegen.h` & `src/codegen.cpp` — Legacy `CodeGenerator` wrapper forwarding to `CodegenAgent`; not included by `main.cpp` or `agentic_orchestrator.h`.
- `src/ir_analyzer.h` & `src/ir_analyzer.cpp` — Legacy `IRAnalyzer` wrapper; not included by any other C++ file.
- `test_cases_100.json` (and `generate_100_tests.py` once generated) — Not imported or read by any file in `src/`, `resilient/`, `tests/`, `tools/`, `web/`, or `apps/`.
- `web/dataset_bundle.js` — Duplicates weak-password data already in `data/breach_corpus.txt` and inline in `web/Enhanced_Compiler.html`; only referenced by `web/test_suite_standalone.html`.
- `apps/passkey-auth/docker-compose.yml`, `apps/passkey-auth/docker-compose.prod.yml`, `apps/passkey-auth/docker/Caddyfile.example` — Standalone `passkey-auth` compose/proxy templates superseded by root `docker-compose.local.yml` and `docker/Caddyfile.local` for the integrated 4-container stack.

---

## 5. FEATURES

| Feature | Key Files | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Passkey Account Registration (Discoverable)** | `apps/passkey-auth/src/app/register/page.tsx`, `CreateAccountView.tsx`, `api/auth/register/{options,verify}`, `registration-service.ts` | `working` | Uses `residentKey: "required"`, `userVerification: "required"`, ES256/RS256; creates user + passkey (no session cookie yet). |
| **Usernameless Passkey Sign-In & Opaque Sessions** | `apps/passkey-auth/src/app/signin/page.tsx`, `SignInView.tsx`, `api/auth/login/{options,verify}`, `login-service.ts`, `session-service.ts` | `working` | Validates signCount monotonicity, issues 256-bit CSPRNG token stored as SHA-256 in `opaque_sessions`, slides idle TTL. |
| **Step-Up Verification & Account Security Mgmt** | `apps/passkey-auth/src/app/account/page.tsx`, `AccountView.tsx`, `api/auth/step-up/*`, `api/credentials/*`, `api/auth/logout-all`, `account-security-service.ts` | `working` | Add/rename/remove passkeys (blocks last passkey removal unless recovery codes exist), revoke other sessions; 5-min step-up window. |
| **One-Time Recovery Codes & Passkey Re-Enrollment** | `apps/passkey-auth/src/app/recover/page.tsx`, `RecoverAccountView.tsx`, `api/recovery/*`, `recovery-codes.ts` | `working` | Generates 10 HMAC-SHA256-peppered CSPRNG codes; redemption consumes code, revokes all prior sessions, requires new passkey enrollment. |
| **Protected Compiler Workspace (`/compiler`)** | `apps/compiler-workspace/src/app/compiler/page.tsx`, `CompilerWorkspaceView.tsx`, `api/{policies,compile,logout}`, `policy-dsl.ts`, `compiler-service.ts`, `packages/auth-session/` | `working` | Validates `__Host-session` in Postgres; compiles strict `key = value` DSL in TS; stores `.cpp` outside `public/`; per-owner isolation. *(Requires HTTPS/`__Host-session`; see §8.)* |
| **Step-Up Gated Timed `.cpp` Artifact Export** | `apps/compiler-workspace/src/app/compiler/api/artifacts/[id]/{export-link,download}/route.ts`, `artifact-store.ts` | `working` | Requires `authTime <= 300s`, owner match, 120s HMAC-SHA256 signed URL, path-containment check. |
| **Admin Governance Diagnostics (`/compiler/admin`)** | `apps/compiler-workspace/src/app/compiler/admin/page.tsx`, `api/admin/diagnostics/route.ts` | `partial` | Enforces `role === 'admin'` and displays aggregate counts/audit events, but no UI/API exists to promote a user in `compiler_user_roles` (requires manual SQL). |
| **Native C++ Stage Execution from Web Workspace** | `apps/compiler-workspace/src/lib/compiler/native-runner.ts`, `src/env.ts` (`COMPILER_BIN_PATH`) | `partial` | `runFixedStageBinary()` exists & passes unit tests, but is never invoked by `compiler-service.ts` and no C++ binary is packaged in `compiler-workspace` Docker image. |
| **In-Container `g++` Build, Python Pipeline & Corpus Upload** | `apps/compiler-workspace/src/lib/compiler/disabled-actions.ts`, `CompilerWorkspaceView.tsx` | `not started` | Intentionally disabled in UI pending dedicated sandboxed worker containers & object-storage quarantine. |
| **Docker Retention Cleanup (`db:cleanup`)** | `apps/compiler-workspace/src/db/cleanup.mjs`, `src/lib/compiler/cleanup.ts`, `apps/compiler-workspace/Dockerfile` | `broken` | Works locally via Node/tsx, but `Dockerfile` `runner` stage does not copy `src/env.ts` or `src/lib/`, so `node src/db/cleanup.mjs` fails inside the container. |
| **C++14 8-Agent Policy Compiler & CLI** | `src/main.cpp`, `src/agentic_orchestrator.cpp`, `src/agent_*.cpp`, `src/bloom_filter.cpp`, `src/automata.cpp` | `working` | Builds with `g++ -std=c++14`; supports full compile, `--password`, `--telemetry`, `--simulate-attacks`, and `--stage <name>`. |
| **Python Zero-Trust Resilient Pipeline** | `resilient/*.py`, `cli.py`, `demo_faults.py`, `tests/test_resilient.py` | `working` | Requires prebuilt `policy_compiler.exe` / `./policy_compiler` in CWD or explicit `compiler_bin`. |
| **Static HTML Web Compiler Studio** | `web/Enhanced_Compiler.html`, `web/benchmark_scenarios.js`, `web/verify_all_requirements.py`, `tools/verify_enhanced_features.py` | `working` | Standalone browser app; completely disconnected from `apps/passkey-auth` and `apps/compiler-workspace`. |

---

## 6. AGENTS

### C++ Compiler Agents (`src/`, O-A-D-A-V Loop)

All 8 agents are orchestrated sequentially by `AgenticOrchestrator::compilePolicy(...)` and `AgenticOrchestrator::evaluatePassword(...)` (`src/agentic_orchestrator.cpp`), or individually via `policy_compiler --stage <stage>` in `runStageMode(...)` (`src/main.cpp`).

| Agent | Name | Role | Input | Output | File | How It Is Called |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Agent 0** | `AgentAttackDetector` (`AGENT-00-INPUT-GUARD`) | Pre-lexical Policy Security Guard & Attack Shield; blocks prompt/policy injection, security downgrades, code injection, DoS, and inspects generated C++ for backdoors. | Raw policy `std::string` (`inspectPolicyInput`), or generated C++ (`inspectSynthesizedCode`). | `AttackAssessment` (`isAttack`, `category`, `riskLevel`, `riskScore`, `mitigationAction`), or `guard_report.json` in `--stage guard`. | `src/agent_attack_detector.h`, `src/agent_attack_detector.cpp` | `attackDetector.inspectPolicyInput(policySource)` in `AgenticOrchestrator::compilePolicy`; `--stage guard`. |
| **Agent 1** | `LexerAgent` (`AGENT-01-LEXER`) | Lexical tokenization, Levenshtein closest-keyword diagnostics, and literal sanitization. | Raw policy `std::string`. | `std::vector<Token>` + `AgentActionReport`, or `tokens.json` in `--stage lex`. | `src/agent_lexer.h`, `src/agent_lexer.cpp`, `src/lexer.{h,cpp}` | `LexerAgent lexAgent(policySource); lexAgent.execute();` in `compilePolicy` & `--stage lex`. |
| **Agent 2** | `ParserAgent` (`AGENT-02-SYNTAX`) | Recursive-descent parser building typed AST; autonomous safe syntax repair and human-in-the-loop (HITL) repair candidates (`A`/`B`). | `std::vector<Token>` + optional `humanPreApprovedChoice`. | `PolicyAST` + `AgentActionReport` (with `repairCandidates` / `humanApprovalRequired`), or `ast.json` (exit code `20` on HITL needed in `--stage parse`). | `src/agent_parser.h`, `src/agent_parser.cpp`, `src/parser.{h,cpp}`, `src/ast.h` | `ParserAgent parseAgent(tokens, preApprovedRepair); parseAgent.execute();` + `applyHumanApproval(choice)` in `compilePolicy` & `--stage parse`. |
| **Agent 3** | `SemanticAgent` (**Security Gate #1**) | Semantic constraint extraction and satisfiability theorem verification (blocks contradictions like `minLength > maxLength`). | `const PolicyAST&`. | `PolicyConstraints`, `std::vector<SemanticConflict>`, Gate #1 pass/fail, or `constraints.json` in `--stage semantic`. | `src/agent_semantic.h`, `src/agent_semantic.cpp`, `src/semantic.{h,cpp}` | `SemanticAgent semAgent(ast); semAgent.execute();` in `compilePolicy` & `--stage semantic`. |
| **Agent 4** | `PolicyIRAgent` | Policy IR optimization (deduplication/tightening) and regex-to-NFA/DFA construction with Hopcroft minimization. | `PolicyConstraints` + `PolicyAST`. | `PolicyIR`, `std::shared_ptr<DFA>`, `AutomataMetrics`, `IROptimizationRecord[]`, or `ir.json` in `--stage ir`. | `src/agent_policy_ir.h`, `src/agent_policy_ir.cpp`, `src/ir.{h,cpp}`, `src/automata.{h,cpp}` | `PolicyIRAgent irAgent(constraints, ast); irAgent.execute();` in `compilePolicy` & `--stage ir`. |
| **Agent 5** | `CodegenAgent` (**Security Gate #2**) | Hardened C++ validator synthesizer + static Bloom filter (`FNV-1a` + `MurmurMix`, `k=10`) + 6-point static security audit + `inspectSynthesizedCode`. | `PolicyConstraints`, `outputPath`, optional `DFA`, `dictionaryPath`, `breachCorpusPath`. | `generated_validator.cpp` (bounded 4096-byte input, volatile memory scrubbing), `generated_bloom_manifest.json`, `checklist`, or `validator.cpp` in `--stage codegen` / `audit_report.json` in `--stage audit`. | `src/agent_codegen.h`, `src/agent_codegen.cpp`, `src/bloom_filter.{h,cpp}` | `CodegenAgent cgAgent(...); cgAgent.execute();` in `compilePolicy`, `--stage codegen`, & `--stage audit`. |
| **Agent 6** | `ValidationAgent` | Validation oracle generating equivalence-partition & boundary test cases + blocklist/Leetspeak security test suite. | `PolicyConstraints`, `targetCppPath`, `dictionaryPath`, `breachCorpusPath`. | `testMatrix`, `blocklistTests`, `conformanceRate`, or `test_report.json` in `--stage test`. *(Also `evaluateSingle(pwd, c, failures)`.)* | `src/agent_validation.h`, `src/agent_validation.cpp` | `ValidationAgent valAgent(...); valAgent.execute();` in `compilePolicy`, `evaluatePassword`, & `--stage test`. |
| **Agent 7** | `SecurityAuditAgent` | Neuro-symbolic threat profiler performing Leetspeak normalization, breach/dictionary lookup, pattern checks, and Shannon entropy scoring. | `candidatePassword`, `PolicyConstraints`, `dictionaryPath`, `breachCorpusPath`. | `ProfessionalSecurityReport` (entropy bits, strength tier, exposure flags, recommended action) + `AgentActionReport`. | `src/agent_security_audit.h`, `src/agent_security_audit.cpp`, `src/leetspeak.{h,cpp}`, `src/neurosymbolic.{h,cpp}` | `SecurityAuditAgent auditAgent(password, finalConstraints, dictPath, breachPath); auditAgent.execute();` in `AgenticOrchestrator::evaluatePassword`. |

### Python Resilient Pipeline Roles (`resilient/`)

| Role | Class / Module | Role | Input | Output | File | How It Is Called |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Coordinator (Agent 0)** | `Coordinator` | Submits policy job (zero approval power), copies canonical `policy.txt`, invokes intake gates, queues `lex` stage on consensus. | `policy_path`, optional `gate_a_override` | `(success, job_id, message)` + `jobs`/`stages` rows in SQLite ledger. | `resilient/coordinator.py` | `python cli.py submit <policy>` (`resilient/cli.py`). |
| **Intake Gates** | `IntakeGateManager`, `check_gate_b`, `run_gate_a`, `run_gate_p` | 3-gate consensus (`>=2/3 PASS`, `Gate-P` mandatory): C++ guard (`Gate-A`), Python strict allowlist/ASCII parser (`Gate-B`), C++ lex+parse (`Gate-P`). | `policy_path`, `job_id`, `compiler_bin` | Signed gate vote envelopes (`PASS`/`BLOCK`) + consensus decision. | `resilient/gates.py` | Called by `Coordinator.submit_job()`. |
| **Broker** | `Broker` | Polls SQLite WAL ledger, reclaims expired leases (watchdog), advances `TRANSITION_TABLE`, triggers `Releaser` when stages finish. | SQLite DB (`resilient.db`), `keys_dir` | Stage transitions (`READY`/`DONE`), lease recovery events. | `resilient/broker.py` | `python -m resilient.broker` or spawned by `cli.py` / `demo_faults.py`. |
| **Workers (7 roles)** | `Worker` (`lexer`, `parser`, `semantic`, `ir`, `codegen`, `tester`, `auditor`) | Atomically leases `READY` stage for its role, verifies `input_hash`, invokes `policy_compiler --stage ...`, hashes output, signs result envelope. | Signed task envelope + upstream artifact | Single role-scoped artifact + signed result envelope (+ Gate-1/Gate-2 approval for `semantic`/`auditor`). | `resilient/worker.py` | `python -m resilient.worker --role <role>` or spawned by `cli.py` / `demo_faults.py`. |
| **Releaser & Verifier** | `Releaser`, `verify_release` | Verifies genesis-to-head ledger SHA-256 chain, continuous artifact hash chain, Gate-1/Gate-2 approvals, and conformance; writes/verifies `manifest.sig`. | `job_id` artifacts + ledger events | `release/<job_id>/{validator.cpp, audit_report.json, manifest.json, manifest.sig}`. | `resilient/releaser.py` | Triggered by `Broker`; verified via `python cli.py verify <release_dir>`. |

---

## 7. UI MAP

### A. Passkey Auth App (`apps/passkey-auth`, port `3000` / Caddy `/`, `/auth/*`)

| Route / Path | File(s) | What It Shows |
| :--- | :--- | :--- |
| `/` | `src/app/page.tsx`, `SiteHeader.tsx`, `PasskeyExplainer.tsx` | Landing overview: hero explaining passwordless WebAuthn/FIDO2, CTAs to `/signin`, `/register`, `/account`, 3 security guarantee cards, and `PasskeyExplainer` sidebar. |
| `/register` | `src/app/register/page.tsx`, `src/components/views/CreateAccountView.tsx` | Account creation form (`email`, `displayName`, optional passkey `friendlyName`), triggers WebAuthn `startRegistration`, shows status banner and link to `/signin`. |
| `/signin` | `src/app/signin/page.tsx`, `src/components/views/SignInView.tsx` | Usernameless sign-in (`Use a passkey`), links to `/register` and `/recover`, troubleshooting card; redirects to sanitized `?returnTo=/compiler...` or `/account`. |
| `/account` | `src/app/account/page.tsx`, `src/components/views/AccountView.tsx` | Server-gated account dashboard (redirects to `/signin` if unauthenticated): session & step-up freshness status, manual `Verify passkey now`, `Revoke all other sessions`, `Sign out`, one-time recovery code generator/display (10 codes shown once), enrolled passkeys table (rename/remove/add), and recent security audit events. |
| `/recover` | `src/app/recover/page.tsx`, `src/components/views/RecoverAccountView.tsx` | Account recovery form (`email`, `recoveryCode`, optional replacement passkey label); consumes one-time code, revokes prior sessions, enrolls new passkey, redirects to `/account`. |
| Error / 404 | `src/app/error.tsx`, `global-error.tsx`, `not-found.tsx` | Safe error boundary & 404 views without stack traces. |

### B. Compiler Workspace App (`apps/compiler-workspace`, port `3001` / Caddy `/compiler*`)

| Route / Path | File(s) | What It Shows |
| :--- | :--- | :--- |
| `/` | `src/app/page.tsx` | Immediate server `redirect('/compiler')`. |
| `/compiler` | `src/app/compiler/page.tsx`, `AuthenticatedHeader.tsx`, `CompilerWorkspaceView.tsx` | Server-gated workspace (redirects unauthenticated users to `/auth/sign-in?returnTo=%2Fcompiler`): step-up export badge + `/auth/account` link, **Protected Server Compiler** form (`name`, `dslSource`), **Client-Only Synthetic Password Lab** (entropy/character-class preview in React state only), **Saved Policies & Private Validator Artifacts** table with step-up-gated `.cpp` download button, **Disabled Sandboxed Actions** list, and **Recent Workspace Audit Events**. |
| `/compiler/admin` | `src/app/compiler/admin/page.tsx`, `AuthenticatedHeader.tsx`, `AccessDeniedView.tsx` | Admin-only governance dashboard (`role === 'admin'`, else renders `AccessDeniedView`): aggregate counts (total policies, private artifacts, blocked security events) and workspace-wide recent audit events. |
| `/compiler/access-denied` | `src/app/compiler/access-denied/page.tsx`, `AccessDeniedView.tsx` | Access-denied view with link back to `/compiler`. |
| Error / 404 | `src/app/error.tsx`, `global-error.tsx`, `not-found.tsx` | Safe error boundary & 404 views. |

### C. Static Web Compiler Studio (`web/`, opened directly in browser, zero backend)

| Page / Module / Tab | File(s) | What It Shows |
| :--- | :--- | :--- |
| **Main Studio Shell** | `web/Enhanced_Compiler.html`, `web/benchmark_scenarios.js`, `web/nitw_crest_web.png` | Single-page IDE with 4 top-level module tabs (`switchAcademicModule`): |
| ↳ Tab 1: `Compiler` | `web/Enhanced_Compiler.html` (`#module-compiler`) | Policy DSL 2.0 editor, preset loaders, compile button, and agent stage summary cards. |
| ↳ Tab 2: `Password Test` | `web/Enhanced_Compiler.html` (`#module-tester`) | Manual password evaluation lab (`[EVALUATE / VALIDATE]` / `Enter`), rule pass/fail breakdown, score/verdict banners. |
| ↳ Tab 3: `Logs` (9 Dock Tabs) | `web/Enhanced_Compiler.html` (`#module-inspector`, `switchDockTab`) | Dock sub-tabs: **1) Agent Telemetry** (O-A-D-A-V trace table), **2) Diagnostics** (stage errors/warnings/health card + filters), **3) Security Analysis** (4-card char/pattern/dict/entropy grid), **4) Blocklist & Bloom Filter** (3,000-entry corpus + `localStorage` custom blocklist + Bloom metrics), **5) Automata DFA & AST/IR** (interactive SVG DFA graph + minimized states), **6) Generated Code** (synthesized C++ preview), **7) Tokens** (lexical token stream), **8) Test Results** (100 policy test results), **9) Compiler Log** (console/pipeline log). |
| ↳ Tab 4: `Benchmark` | `web/Enhanced_Compiler.html` (`#module-benchmark`) | Runs 55 security/resilience benchmark vectors from `benchmark_scenarios.js`. |
| **Standalone Blocklist Test** | `web/test_suite_standalone.html`, `web/dataset_bundle.js` | Standalone Bloom filter & blocklist verification HTML page. |
| **Verification Runner** | `web/test_compiler_verification.html` | Machine-generated HTML runner produced by `web/generate_verification.py`. |

---

## 8. KNOWN BUGS / RISKS / HARDCODED VALUES

1. **HTTP Local Dev Cookie Name Mismatch (`passkey_session` vs `__Host-session`):**
   - `apps/passkey-auth/src/lib/session/session-cookie.ts` emits `passkey_session` when `NODE_ENV !== 'production'` and `AUTH_ORIGIN` is `http://...`, whereas `packages/auth-session/src/cookie.ts` hardcodes `SESSION_COOKIE_NAME = '__Host-session'`. Running both apps locally over plain HTTP breaks session sharing; they **must** run behind HTTPS (`https://app.localtest.me` or `NODE_ENV=production` HTTPS) to share `__Host-session`.
2. **Three Incompatible Policy DSL Dialects Across Subsystems:**
   - `apps/compiler-workspace/src/lib/compiler/policy-dsl.ts` uses `key = value` (`min_length = 14`, `require_upper = true`, `ban_repeats = true`, `min_entropy = 60`).
   - C++ compiler (`src/parser.cpp`, `tests/policy_dsl2.txt`) uses space-separated DSL 2.0 (`minLength 12`, `require uppercase 1`, `forbid spaces`, `forbid sequence 3`, `blacklist "password"`, `strength minimum strong`).
   - Python `Gate-B` (`resilient/gates.py`) enforces `minLength`, `maxLength`, `require`, `forbid`, `blacklist`, `strength minimum`, while `README.md` cheatsheet lists `no_spaces`, `max_sequence`, `max_repeated` (not matched by `Gate-B` regexes!).
3. **`compiler-workspace` Retention Cleanup Script Broken Inside Docker (`apps/compiler-workspace/Dockerfile`):**
   - `apps/compiler-workspace/src/db/cleanup.mjs` imports `../env.ts`, `../lib/compiler/cleanup.ts`, and `../lib/security/logger.ts`, but `Dockerfile` `runner` stage only copies `.next/standalone`, `.next/static`, and `src/db` — omitting `src/env.ts` and `src/lib/`. Running `node src/db/cleanup.mjs` inside the container will fail with module-not-found.
4. **Hardcoded Caddy Domain & WebAuthn TLS Trust Risk (`docker/Caddyfile.local`):**
   - `docker/Caddyfile.local` hardcodes `app.localtest.me` with `tls internal` and `header Referer *app.localtest.me/compiler*`.
   - Browsers reject WebAuthn (`navigator.credentials.create/get`) or `__Host-` cookies on untrusted self-signed certificates unless Caddy's internal root CA is trusted in the OS/browser (or `ignoreHTTPSErrors` is used only in automated tests—WebAuthn itself in real Chrome typically requires a valid/trusted cert).
5. **WebAuthn `rpID` / `AUTH_ORIGIN` Permanence:**
   - Changing `AUTH_RP_ID` (`app.localtest.me`) or `AUTH_ORIGIN` (`https://app.localtest.me`) invalidates all existing WebAuthn credentials in PostgreSQL (`passkeys` are cryptographically bound to `rpIdHash` and `origin`).
6. **Hardcoded `localhost` / Port / Path Values:**
   - `apps/passkey-auth/playwright.config.ts`: `http://localhost:3100`, `AUTH_RP_ID: 'localhost'`, `DATABASE_URL` `postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth`.
   - `apps/compiler-workspace/playwright.config.ts`: `http://localhost:3102`, `DATABASE_URL` `...@localhost:5432/passkey_auth`.
   - `apps/passkey-auth/src/tests/*` & `apps/compiler-workspace/src/tests/*`: fallback `localhost:5432` DB URLs and `http://localhost:3000` / `3100` test origins.
   - `apps/passkey-auth/src/db/seed.ts`: hardcodes `127.0.0.1:dev-seed` IP hash input and `handle: 'dev-sample-user'`.
   - `apps/compiler-workspace/Dockerfile`: build-time placeholders `https://placeholder.invalid`, `localhost:5432`, `PORT=3001`; `apps/passkey-auth/Dockerfile`: `PORT=3000`.
   - `.clangd`: hardcodes `C:/MinGW/lib/gcc/mingw32/6.3.0/...`; `.vscode/c_cpp_properties.json`: hardcodes `C:/MinGW/bin/g++.exe`.
   - `README.md` line 87: stale `file:///c:/Users/chakr/Password_Policy_Compiler/02_ENHANCED_PROJECT/web/Enhanced_Compiler.html`.
   - `src/main.cpp`: defaults to `generated_validator.cpp` in CWD and retains legacy `CODE/breach_corpus.txt` & `CODE/dictionary.txt` fallback paths.
7. **No UI/API to Grant `admin` Role (`compiler_user_roles`):**
   - `drizzle-registration-repo.ts` atomically inserts `{ userId, role: 'user' }` into `compiler_user_roles` on signup (least privilege), and `seed.ts` does not insert a `compiler_user_roles` row. Promoting an account to `'admin'` to access `/compiler/admin` requires direct SQL against PostgreSQL.
8. **Docs vs. Code Drift (`apps/passkey-auth/docs/api-contract.md`):**
   - `api-contract.md` documents `{ handle }`, `__Host-passkey_session`, `recoveryCodes` returned on `register/verify`, and `mode: "step_up"` on `/api/auth/login/options`, whereas the actual routes use `{ email }`, `__Host-session`, explicit `/api/recovery/codes/regenerate`, and `/api/auth/step-up/{options,verify}`.
9. **Process-Local Concurrency Map (`apps/compiler-workspace/src/lib/compiler/compiler-service.ts`):**
   - `activeCompilesByUser` (`MAX_CONCURRENT_COMPILES_PER_USER = 2`) is stored in Node memory, so it applies per-container rather than cluster-wide if scaled horizontally.
10. **Banner Count Inconsistency (`src/main.cpp` vs `src/agentic_orchestrator.cpp`):**
    - `main.cpp` and `build_and_run.bat` print `"7 Specialized AI Compiler Agents"` while `agentic_orchestrator.cpp` runs and logs `"8 AI AGENTS"` (Agent 0 through Agent 7).

---

## 9. HOW TO DEMO (Step-by-Step for a Professor)

### Part A: Live 4-Container Passkey + Protected Compiler Stack (10 min)

1. **Pre-flight Check (before meeting):**
   - Ensure Docker Desktop is running and `.env.local` is populated (with `AUTH_ORIGIN=https://app.localtest.me`, `AUTH_ALLOWED_ORIGINS=https://app.localtest.me`, `AUTH_RP_ID=app.localtest.me`, high-entropy 32+ char secrets for `RECOVERY_PEPPER`, `AUDIT_HASH_KEY`, `ARTIFACT_SIGNING_SECRET`, and `DATABASE_URL` pointing to `@postgres:5432/...`).
   - Build & launch:
     ```powershell
     docker build -f apps/passkey-auth/Dockerfile -t passkey-auth:latest apps/passkey-auth
     docker build -f apps/compiler-workspace/Dockerfile -t passkey-compiler-workspace:latest .
     docker compose -f docker-compose.local.yml --env-file .env.local up -d
     docker compose -f docker-compose.local.yml ps
     ```
   - Confirm all 4 containers (`ppc-local-postgres`, `ppc-local-passkey-auth`, `ppc-local-compiler-workspace`, `ppc-local-caddy`) show `healthy`.
   - *(Important)* Trust Caddy's local root CA certificate from `local_caddy_data` (or verify `https://app.localtest.me` loads cleanly in Chrome/Edge) so browser WebAuthn allows passkey creation.
2. **Demonstrate Fail-Closed Integration Boundary:**
   - Open `https://app.localtest.me/compiler` in a fresh/incognito window.
   - Point out that `compiler-workspace` rejects unauthenticated access server-side and redirects safely to `https://app.localtest.me/auth/sign-in?returnTo=%2Fcompiler`.
3. **Create a Passwordless Passkey Account:**
   - Click **Create an account** (`/register`), enter an email + display name + passkey label, and approve Windows Hello / Touch ID / Chrome DevTools Virtual Authenticator.
   - Explain: Zero passwords stored; only public key + `credentialId` saved in PostgreSQL.
4. **Usernameless Sign-In & Return to Compiler:**
   - Go to `/signin` (or `/auth/sign-in?returnTo=%2Fcompiler`), click **Use a passkey** (no username typed), approve prompt -> lands in `/compiler` (signup automatically provisioned the `'user'` role in `compiler_user_roles`).
5. **Compile a Policy & Demonstrate Step-Up Export:**
   - In `/compiler`, keep or edit the Policy DSL (`min_length = 14`, `min_entropy = 60`, etc.) and click **Compile & save policy**.
   - Show the compiled IR summary, SHA-256 hash, and `POLICY_COMPILED` audit event.
   - Click **Download C++ validator** to download `validator-<id>.cpp` via the 120s HMAC-signed link (requires fresh passkey verification within 5 minutes; if expired, show `STEP_UP_REQUIRED` linking to `/auth/account`).
6. **Show Account Security & Recovery Codes (`/account`):**
   - Click **Account security** (`/auth/account`), click **Verify passkey & generate recovery codes**, and show the 10 single-use CSPRNG codes (displayed once, stored as HMAC-SHA256 digests). Show the **Recent Security Events** log and **Enrolled Passkeys** table.

### Part B: C++ 8-Agent Compiler & Attack Defense (5 min)

1. **Build & Run C++ Compiler (`g++` / MinGW required):**
   ```powershell
   .\build_and_run.bat
   ```
   - Evaluates `tests/policy_dsl2.txt`, emits `generated_validator.cpp` + `generated_bloom_manifest.json`.
2. **Show Attack Detection & Telemetry:**
   ```powershell
   .\policy_compiler.exe tests\test_attack_prompt_injection.txt
   .\policy_compiler.exe tests\policy_dsl2.txt --password "P@ssw0rd123" --telemetry
   .\policy_compiler.exe --simulate-attacks
   ```
   - Highlights Agent 0 blocking prompt injection, Agent 3 Gate #1 (`tests\test_contradiction.txt`), Agent 2 HITL repair (`tests\test_ambiguous.txt`), and 28-case attack simulation metrics.

### Part C: Static Web Studio & Resilient Fault-Injection Demo (5 min)

1. **Visual Compiler Studio:** Open `web/Enhanced_Compiler.html` in browser -> compile a policy -> test a weak password in **Password Test** -> inspect **Logs** sub-tabs (**Agent Telemetry**, **Automata DFA & AST/IR**, **Blocklist & Bloom Filter**) -> run **Benchmark**.
2. **Fault-Injection Benchmark (Zero-Trust Resilient Pipeline):**
   ```powershell
   python demo_faults.py
   ```
   - Demonstrates all 5 automated fault scenarios (coordinator kill, forged approval/compromised Gate-A, mid-codegen worker kill + lease recovery, artifact tampering detection, broker kill & WAL restart).
