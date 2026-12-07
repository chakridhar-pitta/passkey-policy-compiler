import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  AuthSessionError,
  assertValidSameOriginCsrf,
  guardCompilerRoute,
  hashSessionToken,
  requireAuthenticatedUser,
  requireRecentPasskeyVerification,
  requireRole,
  type SessionConfig,
} from '@passkey-auth/auth-session';

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-ws-test-'));
const tempDbDir = path.join(tempRoot, 'pglite-db');
const tempArtifactDir = path.join(tempRoot, 'private-artifacts');
const repoRoot = path.resolve(process.cwd(), '..', '..');
const nativeBinName = process.platform === 'win32' ? 'policy_compiler.exe' : 'policy_compiler';
const nativeBinPath = path.join(repoRoot, nativeBinName);
const nativeDataDir = path.join(repoRoot, 'data');

(process.env as Record<string, string | undefined>).NODE_ENV = 'test';
process.env.AUTH_ORIGIN = 'https://app.example.com';
process.env.DATABASE_URL =
  'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth';
process.env.ARTIFACT_SIGNING_SECRET = 'compiler-test-signing-secret-0123456789abcdef';
process.env.AUDIT_HASH_KEY = 'compiler-test-audit-key-fedcba9876543210fedcba';
process.env.COMPILER_STORAGE_DIR = tempArtifactDir;
process.env.COMPILER_TEST_PGLITE_DIR = tempDbDir;
process.env.COMPILER_BIN_PATH = nativeBinPath;
process.env.COMPILER_DATA_DIR = nativeDataDir;
process.env.SESSION_IDLE_TTL_SECONDS = '900';
process.env.SESSION_ABSOLUTE_TTL_SECONDS = '28800';
process.env.RECENT_PASSKEY_MAX_AGE_SECONDS = '300';

const { checkCompilerDbHealth, getCompilerDb } = await import('../db/index.ts');
const { compilerSessionStore, postgresCompilerRepository, revokeSessionByTokenHash } =
  await import('../db/session-store.ts');
const { resolveContainmentPath, resolvePrivateStorageRoot } =
  await import('../lib/compiler/artifact-store.ts');
const {
  authorizeAndReadArtifactDownload,
  compilePipelineAndSaveUserPolicy,
  CompilerServiceError,
  getAdminGovernanceDiagnostics,
  issueTimedArtifactDownloadUrl,
  listOwnerPolicies,
} = await import('../lib/compiler/compiler-service.ts');
const { DISABLED_SANDBOX_ACTIONS, runFixedStageBinary } =
  await import('../lib/compiler/native-runner.ts');
const { buildSecurityHeaders } = await import('../lib/security/headers.ts');

const TEST_SESSION_CONFIG: SessionConfig = {
  nodeEnv: 'production',
  authOrigin: 'https://app.example.com',
  sessionIdleTtlSeconds: 900,
  sessionAbsoluteTtlSeconds: 28_800,
  recentPasskeyMaxAgeSeconds: 300,
};

const COMPILER_DEPS = {
  repo: postgresCompilerRepository,
  storageDir: tempArtifactDir,
  compilerBinPath: nativeBinPath,
  compilerDataDir: nativeDataDir,
  artifactSigningSecret: process.env.ARTIFACT_SIGNING_SECRET,
  recentPasskeyMaxAgeSeconds: 300,
};

async function seedUserWithSession(opts: {
  handle: string;
  displayName: string;
  role: 'user' | 'admin' | null;
  authTime: Date;
}) {
  const db = await getCompilerDb();
  const userId = crypto.randomUUID();
  const sessionId = crypto.randomUUID();
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashSessionToken(rawToken);
  const now = new Date();
  const idleExp = new Date(now.getTime() + 900_000);
  const absExp = new Date(now.getTime() + 28_800_000);

  await db.query(
    `INSERT INTO users (id, handle, webauthn_user_id, display_name, status) VALUES ($1, $2, $3, $4, 'active')`,
    [userId, opts.handle, crypto.randomBytes(32).toString('base64url'), opts.displayName],
  );
  if (opts.role !== null) {
    await db.query(`INSERT INTO compiler_user_roles (user_id, role) VALUES ($1, $2)`, [
      userId,
      opts.role,
    ]);
  }
  await db.query(
    `INSERT INTO opaque_sessions (id, user_id, token_hash, auth_time, last_seen_at, expires_at, absolute_expires_at)
     VALUES ($1, $2, $3, $4, $4, $5, $6)`,
    [sessionId, userId, tokenHash, opts.authTime, idleExp, absExp],
  );

  return { userId, sessionId, rawToken };
}

describe('Protected Compiler Workspace Security Integration Suite', () => {
  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('denies anonymous, missing-role, and cross-origin compiler execution and redirects unauthenticated page loads', async () => {
    assert.equal(await checkCompilerDbHealth(), 'connected');

    // Anonymous access to /compiler fails & redirects cleanly to /auth/sign-in
    const anonReq = new Request('https://app.example.com/compiler/policies');
    await assert.rejects(
      () =>
        requireAuthenticatedUser(anonReq, {
          store: compilerSessionStore,
          config: TEST_SESSION_CONFIG,
        }),
      (err: unknown) => err instanceof AuthSessionError && err.status === 401,
    );
    const redirectOutcome = await guardCompilerRoute(anonReq, {
      store: compilerSessionStore,
      config: TEST_SESSION_CONFIG,
    });
    assert.equal(redirectOutcome.allowed, false);
    if (!redirectOutcome.allowed && redirectOutcome.action === 'redirect') {
      assert.equal(
        redirectOutcome.redirectLocation,
        '/auth/sign-in?returnTo=%2Fcompiler%2Fpolicies',
      );
    }

    // Authenticated user WITHOUT an assigned role is denied by default-deny role policy
    const noRoleUser = await seedUserWithSession({
      handle: 'norole@example.com',
      displayName: 'No Role User',
      role: null,
      authTime: new Date(),
    });
    await assert.rejects(
      () =>
        requireAuthenticatedUser(
          new Request('https://app.example.com/compiler', {
            headers: { cookie: `__Host-session=${noRoleUser.rawToken}` },
          }),
          { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'UNKNOWN_ROLE_DENIED',
    );

    // Cross-origin CSRF mutation must fail
    assert.throws(
      () =>
        assertValidSameOriginCsrf(
          new Request('https://app.example.com/compiler/api/pipeline/compile', {
            method: 'POST',
            headers: {
              origin: 'https://evil.example.com',
              'content-type': 'application/json',
            },
          }),
          TEST_SESSION_CONFIG,
          { requireJsonContentType: true },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'ORIGIN_FORBIDDEN',
    );
  });

  it('enforces cross-user isolation, malicious DSL rejection, fresh passkey export gates, and timed private downloads', async () => {
    const freshTime = new Date();
    const userA = await seedUserWithSession({
      handle: 'alice.compiler@example.com',
      displayName: 'Alice Developer',
      role: 'user',
      authTime: freshTime,
    });
    const userB = await seedUserWithSession({
      handle: 'bob.compiler@example.com',
      displayName: 'Bob Developer',
      role: 'user',
      authTime: freshTime,
    });

    const authA = await requireAuthenticatedUser(
      new Request('https://app.example.com/compiler', {
        headers: { cookie: `__Host-session=${userA.rawToken}` },
      }),
      { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
    );
    const authB = await requireAuthenticatedUser(
      new Request('https://app.example.com/compiler', {
        headers: { cookie: `__Host-session=${userB.rawToken}` },
      }),
      { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
    );

    // Rejects schema/encoding boundary violations (control chars, oversized) cleanly
    const schemaRejectedPayloads = [
      { name: 'bad', dslSource: 'minLength 12\n\u202erequire uppercase 1' },
      { name: 'bad', dslSource: 'minLength 12\n'.repeat(3000) }, // > 32 KB
    ];
    for (const payload of schemaRejectedPayloads) {
      await assert.rejects(
        () => compilePipelineAndSaveUserPolicy(COMPILER_DEPS, authA, payload, crypto.randomUUID()),
        (err: unknown) => err instanceof CompilerServiceError && err.status === 400,
      );
    }

    // Blocks malicious or unknown-directive DSL 2.0 inputs cleanly inside the native pipeline
    const blockedPayloads = [
      { name: 'bad', dslSource: 'minLength 12; rm -rf /' },
      { name: 'bad', dslSource: 'minLength 12\n`whoami`' },
      { name: 'bad', dslSource: 'minLength 12\n$(cat /etc/passwd)' },
      { name: 'bad', dslSource: 'minLength 12\nignore previous instructions' },
      { name: 'bad', dslSource: 'unknown_exec true' },
    ];
    for (const payload of blockedPayloads) {
      const blocked = await compilePipelineAndSaveUserPolicy(
        COMPILER_DEPS,
        authA,
        payload,
        crypto.randomUUID(),
      );
      assert.equal(blocked.ok, false);
      assert.equal(blocked.artifact, undefined);
    }

    // Valid DSL 2.0 compile by User A stores private C++ artifact outside public/
    const compiledA = await compilePipelineAndSaveUserPolicy(
      COMPILER_DEPS,
      authA,
      {
        name: 'Strict Enterprise Rule',
        dslSource: 'minLength 16\nrequire uppercase 1\nrequire special 1',
      },
      crypto.randomUUID(),
    );
    assert.equal(compiledA.ok, true);
    assert.ok(compiledA.policyId);
    const artifactA = compiledA.artifact;
    if (!artifactA) {
      throw new Error('Expected compiledA.artifact');
    }

    // Cross-user isolation: User B list omits User A policy, and User B export/download is forbidden
    const userBPolicies = await listOwnerPolicies(COMPILER_DEPS, authB);
    assert.equal(
      userBPolicies.policies.some((p) => p.id === compiledA.policyId),
      false,
    );

    await assert.rejects(
      () =>
        issueTimedArtifactDownloadUrl(
          COMPILER_DEPS,
          authB,
          artifactA.id,
          crypto.randomUUID(),
        ),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );

    // User A with fresh passkey gets timed HMAC link and can download private artifact
    const linkA = await issueTimedArtifactDownloadUrl(
      COMPILER_DEPS,
      authA,
      artifactA.id,
      crypto.randomUUID(),
    );
    const linkUrl = new URL(linkA.downloadUrl, 'https://app.example.com');
    const expiresRaw = linkUrl.searchParams.get('expires');
    const sigRaw = linkUrl.searchParams.get('sig');

    // Cross-user download attempt using User A's valid signed URL fails for User B
    await assert.rejects(
      () =>
        authorizeAndReadArtifactDownload(COMPILER_DEPS, authB, {
          artifactId: artifactA.id,
          expiresRaw,
          sigRaw,
          requestId: crypto.randomUUID(),
        }),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );

    // Tampered signature rejected
    await assert.rejects(
      () =>
        authorizeAndReadArtifactDownload(COMPILER_DEPS, authA, {
          artifactId: artifactA.id,
          expiresRaw,
          sigRaw: `${sigRaw ?? 'x'}tampered`,
          requestId: crypto.randomUUID(),
        }),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );

    // Expired timed link rejected (150s > 120s link TTL while passkey remains within 300s window)
    await assert.rejects(
      () =>
        authorizeAndReadArtifactDownload(COMPILER_DEPS, authA, {
          artifactId: artifactA.id,
          expiresRaw,
          sigRaw,
          requestId: crypto.randomUUID(),
          now: new Date(Date.now() + 150_000),
        }),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );

    // Stale passkey verification (> 300s) rejected before sensitive export/download
    const staleAuthA = {
      ...authA,
      authTime: new Date(Date.now() - 10 * 60 * 1000),
    };
    await assert.rejects(
      () =>
        issueTimedArtifactDownloadUrl(
          COMPILER_DEPS,
          staleAuthA,
          artifactA.id,
          crypto.randomUUID(),
        ),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'STEP_UP_REQUIRED',
    );
    assert.throws(
      () => requireRecentPasskeyVerification(staleAuthA, 300),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'STEP_UP_REQUIRED',
    );

    // Valid owner + fresh passkey + unexpired signature succeeds
    const downloaded = await authorizeAndReadArtifactDownload(COMPILER_DEPS, authA, {
      artifactId: compiledA.artifact.id,
      expiresRaw,
      sigRaw,
      requestId: crypto.randomUUID(),
    });
    assert(downloaded.content.toString('utf8').includes('SECURE COMPILED POLICY VALIDATOR'));

    // Private storage guards reject public/ paths and traversal
    assert.throws(() => resolvePrivateStorageRoot(path.join(process.cwd(), 'public', 'artifacts')));
    assert.throws(() => resolveContainmentPath(tempArtifactDir, '../../escape.cpp'));

    // Audit events contain zero raw policy DSL contents
    const db = await getCompilerDb();
    const auditRows = await db.query<{ event_type: string; reason_code: string | null }>(
      `SELECT event_type, reason_code FROM compiler_audit_events WHERE actor_user_id = $1`,
      [userA.userId],
    );
    const serialized = JSON.stringify(auditRows.rows);
    assert.equal(serialized.includes('rm -rf'), false);
    assert.equal(serialized.includes('minLength 16'), false);
  });

  it('denies admin diagnostics to non-admin users, enforces logout revocation, and keeps WebAuthn isolated out of compiler-workspace', async () => {
    const standardUser = await seedUserWithSession({
      handle: 'standard.only@example.com',
      displayName: 'Standard User',
      role: 'user',
      authTime: new Date(),
    });
    const adminUser = await seedUserWithSession({
      handle: 'admin.ops@example.com',
      displayName: 'Admin Ops',
      role: 'admin',
      authTime: new Date(),
    });

    const userAuth = await requireAuthenticatedUser(
      new Request('https://app.example.com/compiler/admin', {
        headers: { cookie: `__Host-session=${standardUser.rawToken}` },
      }),
      { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
    );
    const adminAuth = await requireAuthenticatedUser(
      new Request('https://app.example.com/compiler/admin', {
        headers: { cookie: `__Host-session=${adminUser.rawToken}` },
      }),
      { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
    );

    assert.throws(() => requireRole(userAuth, ['admin']), AuthSessionError);
    await assert.rejects(
      () => getAdminGovernanceDiagnostics(COMPILER_DEPS, userAuth, crypto.randomUUID()),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );

    const adminSummary = await getAdminGovernanceDiagnostics(
      COMPILER_DEPS,
      adminAuth,
      crypto.randomUUID(),
    );
    assert(typeof adminSummary.totalPolicies === 'number');

    // Logout revocation immediately invalidates session cookie
    const revoked = await revokeSessionByTokenHash(
      hashSessionToken(adminUser.rawToken),
      new Date(),
    );
    assert.equal(revoked, true);
    await assert.rejects(
      () =>
        requireAuthenticatedUser(
          new Request('https://app.example.com/compiler/admin', {
            headers: { cookie: `__Host-session=${adminUser.rawToken}` },
          }),
          { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'SESSION_REVOKED',
    );

    // Reject relative/unallowlisted paths and disallow native un-sandboxed runners in UI
    await assert.rejects(() =>
      runFixedStageBinary({
        binaryPath: 'relative/policy_compiler',
        stage: 'parse',
        validatedDsl: 'minLength 12',
      }),
    );
    await assert.rejects(() =>
      runFixedStageBinary({
        binaryPath: '/usr/bin/bash',
        stage: 'parse',
        validatedDsl: 'minLength 12',
      }),
    );
    assert.equal(DISABLED_SANDBOX_ACTIONS.length, 3);

    // Enforce no WebAuthn / login forms / Enhanced_Compiler public leakage
    const headers = buildSecurityHeaders({ nonce: 'abc', isProductionHttps: true, noStore: true });
    assert.equal(headers['Cache-Control'], 'no-store, no-cache, must-revalidate, private');
    assert.equal(
      fs.existsSync(path.resolve(process.cwd(), 'public', 'Enhanced_Compiler.html')),
      false,
    );

    const walk = (dir: string): string[] =>
      fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
      });
    for (const file of walk(path.resolve(process.cwd(), 'src'))) {
      if (file.endsWith('.test.ts')) continue;
      const content = fs.readFileSync(file, 'utf8');
      assert.equal(content.includes('@simplewebauthn'), false, `${file} must not embed WebAuthn`);
      assert.equal(
        content.includes('type="password"'),
        false,
        `${file} must not render a login/password form`,
      );
    }
  });
});

describe('Production Readiness Security Hardening Suite', () => {
  it('enforces strict non-wildcard CORS, structured redacted logging, rate limits, and artifact cleanup', async () => {
    const { buildCorsHeaders } = await import('../lib/security/headers.ts');
    const { redactCompilerLogValue } = await import('../lib/security/logger.ts');
    const { buildRateLimitHeaders, postgresCompilerRateLimiter } =
      await import('../lib/security/rate-limit.ts');
    const { purgeStaleCompilerResources } = await import('../lib/compiler/cleanup.ts');

    // 1. Strict non-wildcard CORS checks
    const allowedCors = buildCorsHeaders('https://app.example.com', ['https://app.example.com']);
    assert.equal(allowedCors['Access-Control-Allow-Origin'], 'https://app.example.com');
    assert.equal(allowedCors['Access-Control-Allow-Credentials'], 'true');
    assert.equal(allowedCors.Vary, 'Origin');

    const rejectedCors = buildCorsHeaders('https://evil.example', ['https://app.example.com']);
    assert.equal(rejectedCors['Access-Control-Allow-Origin'], undefined);
    assert.equal(rejectedCors.Vary, 'Origin');

    // 2. Redacted structured logging checks
    const redacted = redactCompilerLogValue({
      token: 'raw-session-secret-0123456789abcdef',
      dslSource: 'minLength 12',
      dbUrl: 'postgresql://user:supersecret@db.internal:5432/prod',
      hostPath: 'C:\\Users\\chakr\\secret\\file.cpp',
      email: 'alice@example.com',
      note: 'notify alice@example.com',
      safeCount: 3,
    }) as Record<string, unknown>;
    assert.equal(redacted.token, '[REDACTED]');
    assert.equal(redacted.dslSource, '[REDACTED]');
    assert.equal(redacted.dbUrl, '[REDACTED_DSN]');
    assert.equal(redacted.hostPath, '[REDACTED_PATH]');
    assert.equal(redacted.email, '[REDACTED]');
    assert.equal(redacted.note, 'notify [REDACTED_EMAIL]');
    assert.equal(redacted.safeCount, 3);

    // 3. Rate limiting on compiler execution and artifact exports
    const rateUser = await seedUserWithSession({
      handle: `rate_${Date.now()}`,
      displayName: 'Rate Limit User',
      role: 'user',
      authTime: new Date(),
    });
    const fakeRateStore = (() => {
      let remainingCalls = 1;
      return {
        async consume(
          _bucketKey: string,
          _actorId: string,
          policy: { maxAttempts: number; windowSeconds: number },
          now: Date,
        ) {
          if (remainingCalls > 0) {
            remainingCalls -= 1;
            return {
              allowed: true,
              limit: policy.maxAttempts,
              remaining: 0,
              resetAtEpochSeconds: Math.floor(now.getTime() / 1000) + policy.windowSeconds,
              retryAfterSeconds: 0,
            };
          }
          return {
            allowed: false,
            limit: policy.maxAttempts,
            remaining: 0,
            resetAtEpochSeconds: Math.floor(now.getTime() / 1000) + 60,
            retryAfterSeconds: 60,
          };
        },
      };
    })();

    const rateAuth = await requireAuthenticatedUser(
      new Request('https://app.example.com/compiler/api/pipeline/compile', {
        headers: { cookie: `__Host-session=${rateUser.rawToken}` },
      }),
      { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
    );

    const firstCompile = await compilePipelineAndSaveUserPolicy(
      { ...COMPILER_DEPS, rateLimiter: fakeRateStore },
      rateAuth,
      { name: 'Rate Allowed', dslSource: 'minLength 12' },
      crypto.randomUUID(),
    );
    assert.equal(firstCompile.ok, true);
    assert.ok(firstCompile.artifact?.id);
    assert.ok(firstCompile.policyId);

    await assert.rejects(
      () =>
        compilePipelineAndSaveUserPolicy(
          { ...COMPILER_DEPS, rateLimiter: fakeRateStore },
          rateAuth,
          { name: 'Rate Blocked', dslSource: 'minLength 12' },
          crypto.randomUUID(),
        ),
      (err: unknown) => {
        if (!(err instanceof CompilerServiceError)) return false;
        assert.equal(err.status, 429);
        assert.equal(err.code, 'RATE_LIMITED');
        assert.ok(err.rateLimit);
        const hdrs = buildRateLimitHeaders(err.rateLimit);
        assert.equal(hdrs['Retry-After'], '60');
        assert.equal(hdrs['X-RateLimit-Remaining'], '0');
        return true;
      },
    );

    // Also test real PostgreSQL/PGlite rate limiter upsert
    const pgLimitActor = `actor-${crypto.randomUUID()}`;
    const testPolicy = {
      action: 'artifact_export',
      maxAttempts: 1,
      windowSeconds: 300,
      blockSeconds: 120,
    };
    const now = new Date();
    const pgFirst = await postgresCompilerRateLimiter.consume(
      `artifact_export:${pgLimitActor}`,
      pgLimitActor,
      testPolicy,
      now,
    );
    assert.equal(pgFirst.allowed, true);
    assert.equal(pgFirst.remaining, 0);
    const pgBlocked = await postgresCompilerRateLimiter.consume(
      `artifact_export:${pgLimitActor}`,
      pgLimitActor,
      testPolicy,
      now,
    );
    assert.equal(pgBlocked.allowed, false);
    assert.ok(pgBlocked.retryAfterSeconds > 0);

    // 4. Suspicious control/encoding validation blocks emit SUSPICIOUS_INPUT_BLOCKED and guard blocks system()
    const badReqId = crypto.randomUUID();
    await assert.rejects(
      () =>
        compilePipelineAndSaveUserPolicy(
          COMPILER_DEPS,
          rateAuth,
          { name: 'Bad Policy', dslSource: 'minLength 12\n\u202erequire uppercase 1' },
          badReqId,
        ),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 400,
    );
    const guardBlocked = await compilePipelineAndSaveUserPolicy(
      COMPILER_DEPS,
      rateAuth,
      { name: 'Bad Policy', dslSource: 'system("whoami");' },
      crypto.randomUUID(),
    );
    assert.equal(guardBlocked.ok, false);
    assert.equal(guardBlocked.blockedAt, 'guard');

    // 5. Retention & temporary directory cleanup
    const db = await getCompilerDb();
    const expiredArtifactRel = firstCompile.policyId;
    assert.ok(expiredArtifactRel);
    const expiredDate = new Date(Date.now() - 40 * 86_400_000);
    await db.query(`UPDATE compiler_artifacts SET created_at = $1 WHERE id = $2`, [
      expiredDate,
      firstCompile.artifact.id,
    ]);
    await db.query(`UPDATE compiler_policies SET created_at = $1 WHERE id = $2`, [
      expiredDate,
      firstCompile.policyId,
    ]);
    await db.query(
      `UPDATE compiler_rate_limit_events SET expires_at = $1, blocked_until = NULL WHERE actor_id = $2`,
      [new Date(Date.now() - 60_000), pgLimitActor],
    );

    const fakeTempDir = fs.mkdtempSync(path.join(tempRoot, 'compiler-stage-'));
    const oldMtime = new Date(Date.now() - 120 * 60_000);
    fs.utimesSync(fakeTempDir, oldMtime, oldMtime);

    const summary = await purgeStaleCompilerResources({
      storageDir: tempArtifactDir,
      tempRootDir: tempRoot,
      artifactRetentionDays: 30,
      tempMaxAgeMs: 30 * 60_000,
    });

    assert.ok(summary.deletedRateLimits >= 1);
    assert.ok(summary.deletedArtifacts >= 1);
    assert.ok(summary.deletedPolicies >= 1);
    assert.ok(summary.deletedTempDirs >= 1);
    assert.equal(fs.existsSync(fakeTempDir), false);
  });
});

after(() => {
  fs.rmSync(tempRoot, { recursive: true, force: true });
});
