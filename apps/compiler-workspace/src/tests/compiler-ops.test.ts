import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import type { SqlExecutor } from '../db/index.ts';
import { purgeStaleCompilerResources } from '../lib/compiler/cleanup.ts';

const repoRoot = path.resolve(process.cwd(), '..', '..');
const promoteMod = (await import(
  pathToFileURL(path.join(repoRoot, 'scripts', 'promote-admin.mjs')).href
)) as {
  normalizeTargetEmail: (raw: string) => string;
  parsePromoteArgs: (argv: string[]) => {
    email: string | null;
    role: string;
    useDocker: boolean;
    help: boolean;
  };
  promoteUserRole: (
    executor: SqlExecutor,
    opts: { email: string; role: string },
  ) => Promise<{ userId: string; role: string }>;
  sanitizeSecretText: (text: string) => string;
};

function wrapPglite(client: PGlite): SqlExecutor {
  return {
    async query<R extends Record<string, unknown> = Record<string, unknown>>(
      text: string,
      params?: readonly unknown[],
    ): Promise<{ rows: R[] }> {
      const res = await client.query<R>(text, params ? [...params] : undefined);
      return { rows: res.rows };
    },
  };
}

async function initMinimalOpsSchema(client: PGlite): Promise<void> {
  await client.exec(`
    CREATE TABLE users (
      id UUID PRIMARY KEY,
      handle TEXT NOT NULL UNIQUE,
      webauthn_user_id TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      status TEXT NOT NULL
    );
    CREATE TABLE compiler_user_roles (
      user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE compiler_policies (
      id UUID PRIMARY KEY,
      owner_user_id UUID NOT NULL,
      name TEXT NOT NULL,
      dsl_source TEXT NOT NULL,
      rules_summary_json TEXT NOT NULL,
      artifact_id UUID,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE compiler_artifacts (
      id UUID PRIMARY KEY,
      owner_user_id UUID NOT NULL,
      policy_id UUID NOT NULL,
      storage_rel_path TEXT NOT NULL,
      cpp_size_bytes INTEGER NOT NULL,
      sha256_hex TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE compiler_rate_limit_events (
      id UUID PRIMARY KEY,
      bucket_key TEXT NOT NULL UNIQUE,
      action TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      attempt_count INTEGER NOT NULL DEFAULT 1,
      window_start TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      blocked_until TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE compiler_audit_events (
      id UUID PRIMARY KEY,
      actor_user_id UUID,
      event_type TEXT NOT NULL,
      outcome TEXT NOT NULL,
      resource_id TEXT,
      request_id TEXT NOT NULL,
      reason_code TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

describe('Container Cleanup & Admin Promotion Operations', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ppc-ops-test-'));

  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('keeps cleanup.mjs self-contained without zod/env imports for standalone container images', () => {
    const cleanupScript = fs.readFileSync(path.join(process.cwd(), 'src', 'db', 'cleanup.mjs'), 'utf8');
    assert.equal(cleanupScript.includes('../env.ts'), false);
    assert.equal(cleanupScript.includes("'zod'"), false);
    assert.equal(cleanupScript.includes("from 'pg'"), true);

    const cleanupLib = fs.readFileSync(
      path.join(process.cwd(), 'src', 'lib', 'compiler', 'cleanup.ts'),
      'utf8',
    );
    assert.equal(/import\s+\{\s*getCompilerDb/.test(cleanupLib), false);

    const dockerfile = fs.readFileSync(path.join(process.cwd(), 'Dockerfile'), 'utf8');
    assert(dockerfile.includes('src/env.ts'));
    assert(dockerfile.includes('src/lib'));
  });

  it('executes purgeStaleCompilerResources cleanly when passed an explicit SqlExecutor', async () => {
    const client = new PGlite();
    await client.waitReady;
    await initMinimalOpsSchema(client);
    const executor = wrapPglite(client);

    const staleDir = fs.mkdtempSync(path.join(tempRoot, 'compiler-stage-'));
    const oldTime = new Date(Date.now() - 2 * 3600 * 1000);
    fs.utimesSync(staleDir, oldTime, oldTime);

    const summary = await purgeStaleCompilerResources({
      db: executor,
      storageDir: path.join(tempRoot, 'artifacts'),
      tempRootDir: tempRoot,
      tempMaxAgeMs: 60_000,
    });
    assert.equal(summary.deletedTempDirs, 1);
    assert.equal(fs.existsSync(staleDir), false);
    await client.close();
  });

  it('promotes existing active users to admin cleanly, rejects unknown/inactive users, and redacts DSN secrets', async () => {
    assert.deepEqual(promoteMod.parsePromoteArgs(['--docker', 'Alice@Example.com']), {
      email: 'Alice@Example.com',
      role: 'admin',
      useDocker: true,
      help: false,
    });
    assert.throws(() => promoteMod.parsePromoteArgs(['--role', 'superadmin', 'a@b.com']));
    assert.throws(() => promoteMod.normalizeTargetEmail('bad email@x.com'));

    const sanitized = promoteMod.sanitizeSecretText(
      'connect postgresql://user:SuperSecret123@postgres:5432/passkey_auth failed Bearer tok_abc',
    );
    assert.equal(sanitized.includes('SuperSecret123'), false);
    assert.equal(sanitized.includes('tok_abc'), false);
    assert(sanitized.includes('[REDACTED_DSN]'));

    const pg = new PGlite();
    await pg.waitReady;
    await initMinimalOpsSchema(pg);
    const executor = wrapPglite(pg);

    const activeUserId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const lockedUserId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    await pg.query(
      `INSERT INTO users (id, handle, webauthn_user_id, display_name, status) VALUES
       ($1, 'alice@example.com', 'handle_alice', 'Alice', 'active'),
       ($2, 'locked@example.com', 'handle_locked', 'Locked', 'locked')`,
      [activeUserId, lockedUserId],
    );

    const promoted = await promoteMod.promoteUserRole(executor, {
      email: 'ALICE@EXAMPLE.COM',
      role: 'admin',
    });
    assert.deepEqual(promoted, { userId: activeUserId, role: 'admin' });

    const roleRes = await pg.query<{ role: string }>(
      `SELECT role FROM compiler_user_roles WHERE user_id = $1`,
      [activeUserId],
    );
    assert.equal(roleRes.rows[0]?.role, 'admin');

    const auditRes = await pg.query<{ event_type: string; reason_code: string }>(
      `SELECT event_type, reason_code FROM compiler_audit_events WHERE resource_id = $1`,
      [activeUserId],
    );
    assert.equal(auditRes.rows[0]?.event_type, 'ADMIN_ROLE_UPDATED');
    assert.equal(auditRes.rows[0]?.reason_code, 'ROLE_ADMIN');

    await assert.rejects(
      () => promoteMod.promoteUserRole(executor, { email: 'missing@example.com', role: 'admin' }),
      /No registered user found/,
    );
    await assert.rejects(
      () => promoteMod.promoteUserRole(executor, { email: 'locked@example.com', role: 'admin' }),
      /locked/,
    );

    await pg.close();
  });
});
