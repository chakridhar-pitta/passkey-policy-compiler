# Passkey Authentication App (`apps/passkey-auth`)

Standalone passwordless WebAuthn/FIDO2 passkey authentication service built with **Next.js (App Router)**, **TypeScript (strict)**, **PostgreSQL**, **Drizzle ORM**, **Zod**, and **`@simplewebauthn/*`** in an isolated **pnpm workspace**.

## Security & Design Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Security Decisions](docs/security-decisions.md)
- [API Contract](docs/api-contract.md)
- [Security Checklist](docs/security-checklist.md)
- [Production Deployment, Backup, Rollback & Incident Response Guide](docs/deployment-guide.md)

---

## Prerequisites

- **Node.js** Current LTS (`>= 22.0.0`)
- **pnpm** (`>= 10.0.0`)
- **Docker** & **Docker Compose** (for PostgreSQL 17 and container builds)

---

## Local Setup (Development)

1. **Enter the isolated app workspace:**

   ```bash
   cd apps/passkey-auth
   ```

2. **Install dependencies:**

   ```bash
   pnpm install
   ```

3. **Create a local `.env` from `.env.example` (never commit `.env`):**

   `.env.example` documents every variable with **no** default values or secrets. Populate local dev values in `.env` cleanly:

   ```bash
   cp .env.example .env
   ```

   - `NODE_ENV=development`
   - `AUTH_ORIGIN=http://localhost:3000` (production **requires** exact `https://...`)
   - `AUTH_RP_ID=localhost` (production requires your valid domain scope)
   - `AUTH_RP_NAME=Keyguard Passkey`
   - `DATABASE_URL=postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth`
   - `RECOVERY_PEPPER` & `AUDIT_HASH_KEY`: distinct `>= 32` character random secrets (`openssl rand -hex 32`)
   - `TRUSTED_PROXY_COUNT=0`, `SESSION_IDLE_TTL_SECONDS=900`, `SESSION_ABSOLUTE_TTL_SECONDS=28800`

4. **Start PostgreSQL and apply additive migrations:**

   ```bash
   docker compose up -d
   pnpm db:migrate:prod
   pnpm db:check -- --live
   ```

5. **Run verification checks:**

   ```bash
   pnpm format:check
   pnpm typecheck
   pnpm lint
   pnpm test
   pnpm build
   pnpm audit --prod
   ```

6. **Start the server and verify health & readiness:**

   ```bash
   pnpm start
   ```

   Verify:

   ```bash
   curl -fsS http://localhost:3000/api/health
   curl -fsS http://localhost:3000/api/ready
   ```

---

## Production Packaging

Build and run the multi-stage container with [`Dockerfile`](Dockerfile), [`docker-compose.prod.yml`](docker-compose.prod.yml), and [`docs/deployment-guide.md`](docs/deployment-guide.md).
