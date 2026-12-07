import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { PGlite } from '@electric-sql/pglite';

const pgliteDir = path.resolve(process.env.COMPILER_TEST_PGLITE_DIR || '.next/e2e-pglite-db');
const artifactDir = path.resolve(process.env.COMPILER_STORAGE_DIR || '.next/e2e-artifacts');
const fixtureFile = path.resolve('.next', 'e2e-session-fixtures.json');

fs.rmSync(pgliteDir, { recursive: true, force: true });
fs.rmSync(artifactDir, { recursive: true, force: true });
fs.mkdirSync(pgliteDir, { recursive: true });
fs.mkdirSync(artifactDir, { recursive: true });

const AUTH_BASE_DDL = [
  `CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    webauthn_user_id TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS opaque_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    auth_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS compiler_user_roles (
    user_id UUID PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS compiler_policies (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    name TEXT NOT NULL,
    dsl_source TEXT NOT NULL,
    rules_summary_json TEXT NOT NULL,
    artifact_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_policies_owner_idx ON compiler_policies(owner_user_id, created_at DESC);`,
  `CREATE TABLE IF NOT EXISTS compiler_artifacts (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    storage_rel_path TEXT NOT NULL,
    cpp_size_bytes INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_artifacts_owner_idx ON compiler_artifacts(owner_user_id, created_at DESC);`,
  `CREATE TABLE IF NOT EXISTS compiler_audit_events (
    id UUID PRIMARY KEY,
    actor_user_id UUID,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'blocked')),
    resource_id TEXT,
    request_id TEXT NOT NULL,
    reason_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS compiler_rate_limit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_key TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    window_start TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    blocked_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
];

function hashToken(raw) {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

async function seedFixtures() {
  const db = new PGlite(pgliteDir);
  await db.waitReady;
  for (const ddl of AUTH_BASE_DDL) {
    await db.query(ddl);
  }

  const now = new Date();
  const staleAuthTime = new Date(now.getTime() - 600_000);
  const idleExp = new Date(now.getTime() + 900_000);
  const expiredIdle = new Date(now.getTime() - 60_000);
  const absExp = new Date(now.getTime() + 3_600_000);

  async function insertSessionUser({ handle, displayName, role, authTime, expiresAt }) {
    const userId = crypto.randomUUID();
    const sessionId = crypto.randomUUID();
    const token = crypto.randomBytes(32).toString('base64url');
    await db.query(
      `INSERT INTO users (id, handle, webauthn_user_id, display_name, status) VALUES ($1, $2, $3, $4, 'active')`,
      [userId, handle, crypto.randomBytes(32).toString('base64url'), displayName],
    );
    await db.query(`INSERT INTO compiler_user_roles (user_id, role) VALUES ($1, $2)`, [
      userId,
      role,
    ]);
    await db.query(
      `INSERT INTO opaque_sessions (id, user_id, token_hash, auth_time, last_seen_at, expires_at, absolute_expires_at)
       VALUES ($1, $2, $3, $4, $4, $5, $6)`,
      [sessionId, userId, hashToken(token), authTime, expiresAt, absExp],
    );
    return { userId, displayName, role, token };
  }

  const standardUser = await insertSessionUser({
    handle: 'alice-e2e',
    displayName: 'Alice Compiler User',
    role: 'user',
    authTime: now,
    expiresAt: idleExp,
  });

  const staleUser = await insertSessionUser({
    handle: 'bob-stale-e2e',
    displayName: 'Bob Stale Session',
    role: 'user',
    authTime: staleAuthTime,
    expiresAt: idleExp,
  });

  const adminUser = await insertSessionUser({
    handle: 'carol-admin-e2e',
    displayName: 'Carol Security Admin',
    role: 'admin',
    authTime: now,
    expiresAt: idleExp,
  });

  const expiredUser = await insertSessionUser({
    handle: 'dave-expired-e2e',
    displayName: 'Dave Expired',
    role: 'user',
    authTime: staleAuthTime,
    expiresAt: expiredIdle,
  });

  await db.close();

  fs.mkdirSync(path.dirname(fixtureFile), { recursive: true });
  fs.writeFileSync(
    fixtureFile,
    JSON.stringify({ standardUser, staleUser, adminUser, expiredUser }, null, 2),
    'utf8',
  );
}

await seedFixtures();

const nextBin = path.resolve(
  'node_modules',
  '.bin',
  process.platform === 'win32' ? 'next.cmd' : 'next',
);

const child = spawn(nextBin, ['start', '-p', '3102'], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
  env: process.env,
});

const shutdown = () => {
  if (!child.killed) {
    child.kill('SIGTERM');
  }
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

child.on('exit', (code) => {
  process.exit(code ?? 0);
});
