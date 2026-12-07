import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { eq } from 'drizzle-orm';

const tempCleanupDbDir = fs.mkdtempSync(path.join(os.tmpdir(), 'passkey-auth-cleanup-'));
(process.env as Record<string, string | undefined>).NODE_ENV = 'test';
process.env.AUTH_ORIGIN = 'http://localhost:3100';
process.env.AUTH_RP_ID = 'localhost';
process.env.AUTH_RP_NAME = 'Keyguard Hardening Test';
process.env.DATABASE_URL =
  'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth';
process.env.RECOVERY_PEPPER = 'hardening-test-pepper-0123456789abcdef';
process.env.AUDIT_HASH_KEY = 'hardening-test-audit-key-fedcba9876543210';
process.env.SESSION_IDLE_TTL_SECONDS = '900';
process.env.SESSION_ABSOLUTE_TTL_SECONDS = '3600';
process.env.PASSKEY_AUTH_TEST_PGLITE_DIR = tempCleanupDbDir;

const { envSchema } = await import('../env.ts');
const { getDb, checkDatabaseReadiness } = await import('../db/index.ts');
const { opaqueSessions, rateLimitEvents, recoveryCodes, users, webauthnChallenges } =
  await import('../db/schema.ts');
const { sanitizeAuditMetadata } = await import('../lib/audit/logger.ts');
const { purgeExpiredSecurityRecords } = await import('../lib/db/cleanup.ts');
const { buildSecurityHeaders, generateCspNonce } = await import('../lib/security/headers.ts');
const { redactLogValue } = await import('../lib/security/logger.ts');
const { assertValidOrigin, OriginForbiddenError } = await import('../lib/security/origin.ts');

function validProdEnv(overrides?: Record<string, string>) {
  return {
    NODE_ENV: 'production',
    AUTH_ORIGIN: 'https://auth.example.com',
    AUTH_RP_ID: 'example.com',
    AUTH_RP_NAME: 'Keyguard Production',
    DATABASE_URL: 'postgresql://app_user:StrongUniqueProdPass99!@db.internal:5432/passkey_auth',
    RECOVERY_PEPPER: 'f91c8e4b2a7d0194e6f8c3a5d2e7b1048c6f9e2a1b4d7c3e9a0f1d2c3b4a5e6f',
    AUDIT_HASH_KEY: 'a12b34c56d78e90f12a34b56c78d90e1f23a45b67c89d01e23f45a67b89c01d2',
    TRUSTED_PROXY_COUNT: '1',
    SESSION_IDLE_TTL_SECONDS: '900',
    SESSION_ABSOLUTE_TTL_SECONDS: '28800',
    ...overrides,
  };
}

describe('Security Hardening Controls', () => {
  after(() => {
    fs.rmSync(tempCleanupDbDir, { recursive: true, force: true });
  });

  it('enforces strict nonce-based CSP without script unsafe-inline, conditional HSTS, and baseline headers', () => {
    const n1 = generateCspNonce();
    const n2 = generateCspNonce();
    assert.notEqual(n1, n2);

    const prodHeaders = buildSecurityHeaders({
      nonce: n1,
      isProductionHttps: true,
      isDev: false,
      noStore: true,
    });
    const csp = prodHeaders['Content-Security-Policy']!;
    assert(csp.includes(`script-src 'self' 'nonce-${n1}' 'strict-dynamic'`));
    assert.equal(csp.includes("script-src 'self' 'unsafe-inline'"), false);
    assert.equal(csp.includes("'unsafe-eval'"), false);
    assert(csp.includes('upgrade-insecure-requests'));
    assert(csp.includes("frame-ancestors 'none'"));
    assert(csp.includes("object-src 'none'"));
    assert.equal(prodHeaders['Strict-Transport-Security'], 'max-age=31536000; includeSubDomains');
    assert.equal(prodHeaders['X-Content-Type-Options'], 'nosniff');
    assert.equal(prodHeaders['X-Frame-Options'], 'DENY');
    assert.equal(prodHeaders['Cross-Origin-Opener-Policy'], 'same-origin');
    assert.equal(prodHeaders['Cross-Origin-Resource-Policy'], 'same-origin');
    assert.equal(prodHeaders['Cache-Control'], 'no-store, no-cache, must-revalidate, private');

    const localHeaders = buildSecurityHeaders({
      nonce: n2,
      isProductionHttps: false,
      noStore: false,
    });
    assert.equal('Strict-Transport-Security' in localHeaders, false);
    assert.equal('Cache-Control' in localHeaders, false);
    assert.equal(
      localHeaders['Content-Security-Policy']!.includes('upgrade-insecure-requests'),
      false,
    );
  });

  it('refuses unsafe production environment configurations and enforces exact origin allowlists', () => {
    assert.equal(envSchema.safeParse(validProdEnv()).success, true);

    const unsafeCases: Record<string, string>[] = [
      { AUTH_ORIGIN: 'http://auth.example.com' },
      { AUTH_ORIGIN: 'https://localhost:3000', AUTH_RP_ID: 'localhost' },
      { AUTH_ORIGIN: 'https://auth.example.com/', AUTH_RP_ID: 'example.com' },
      { AUTH_RP_ID: 'localhost' },
      { RECOVERY_PEPPER: 'dev-only-0123456789abcdef0123456789abcdef' },
      { AUDIT_HASH_KEY: 'changeme-0123456789abcdef0123456789abcdef' },
      { RECOVERY_PEPPER: 'a'.repeat(64) },
      {
        AUDIT_HASH_KEY: 'f91c8e4b2a7d0194e6f8c3a5d2e7b1048c6f9e2a1b4d7c3e9a0f1d2c3b4a5e6f',
      },
      { DATABASE_URL: 'postgresql://passkey_auth:passkey_auth_dev_only@db:5432/passkey_auth' },
      { AUTH_ALLOWED_ORIGINS: 'https://*.example.com' },
      { AUTH_ALLOWED_ORIGINS: 'https://evil.org,https://auth.example.com' },
      { AUTH_ALLOWED_ORIGINS: 'https://login.example.com' }, // omits AUTH_ORIGIN
    ];

    for (const bad of unsafeCases) {
      const res = envSchema.safeParse(validProdEnv(bad));
      assert.equal(res.success, false, `Expected failure for override ${JSON.stringify(bad)}`);
    }

    const multiOriginOk = envSchema.safeParse(
      validProdEnv({ AUTH_ALLOWED_ORIGINS: 'https://auth.example.com,https://login.example.com' }),
    );
    assert.equal(multiOriginOk.success, true);
  });

  it('blocks CSRF and spoofed origins on state-changing requests', () => {
    const env = {
      AUTH_ORIGIN: 'https://auth.example.com',
      AUTH_ALLOWED_ORIGINS: 'https://auth.example.com,https://login.example.com',
    };

    // Allowed exact origins
    assert.doesNotThrow(() =>
      assertValidOrigin(
        new Request('https://auth.example.com/api/auth/logout', {
          method: 'POST',
          headers: { origin: 'https://auth.example.com', 'sec-fetch-site': 'same-origin' },
        }),
        env,
      ),
    );
    assert.doesNotThrow(() =>
      assertValidOrigin(
        new Request('https://auth.example.com/api/auth/logout', {
          method: 'POST',
          headers: { origin: 'https://login.example.com', 'sec-fetch-site': 'same-site' },
        }),
        env,
      ),
    );

    // Cross-site, mismatched origin, null origin, missing all origin signals must fail
    const blockedRequests = [
      new Request('https://auth.example.com/api/auth/logout', {
        method: 'POST',
        headers: { origin: 'https://evil.example.com' },
      }),
      new Request('https://auth.example.com/api/auth/logout', {
        method: 'POST',
        headers: { origin: 'null' },
      }),
      new Request('https://auth.example.com/api/auth/logout', {
        method: 'POST',
        headers: { 'sec-fetch-site': 'cross-site', origin: 'https://auth.example.com' },
      }),
      new Request('https://auth.example.com/api/auth/logout', {
        method: 'POST',
        headers: { referer: 'https://evil.example.com/attack' },
      }),
      new Request('https://auth.example.com/api/auth/logout', {
        method: 'POST',
      }),
    ];

    for (const req of blockedRequests) {
      assert.throws(() => assertValidOrigin(req, env), OriginForbiddenError);
    }
  });

  it('redacts secrets, tokens, challenges, raw assertions, emails, and DSNs from logs and audit metadata', () => {
    const redacted = redactLogValue({
      requestId: 'req-123',
      reasonCode: 'INVALID_ORIGIN',
      token: 'secret-token-value',
      cookie: '__Host-session=abc',
      challenge: 'raw-challenge-b64',
      signature: 'raw-signature-b64',
      recoveryCode: 'ABCDE-FGHIJ-KLMNO-PQRST',
      email: 'alice@example.com',
      nested: {
        publicKey: 'hexkey',
        note: 'Connect failed for postgresql://user:pass@host:5432/db for bob@example.com',
      },
    }) as Record<string, unknown>;

    assert.equal(redacted.requestId, 'req-123');
    assert.equal(redacted.reasonCode, 'INVALID_ORIGIN');
    assert.equal(redacted.token, '[REDACTED]');
    assert.equal(redacted.cookie, '[REDACTED]');
    assert.equal(redacted.challenge, '[REDACTED]');
    assert.equal(redacted.signature, '[REDACTED]');
    assert.equal(redacted.recoveryCode, '[REDACTED]');
    assert.equal(redacted.email, '[REDACTED]');
    const nested = redacted.nested as Record<string, unknown>;
    assert.equal(nested.publicKey, '[REDACTED]');
    assert.equal(String(nested.note).includes('user:pass'), false);
    assert.equal(String(nested.note).includes('bob@example.com'), false);

    const safeAudit = sanitizeAuditMetadata({
      reasonCode: 'PASSKEY_ADDED',
      deviceType: 'multiDevice',
      remainingCount: 9,
      rawToken: 'should-be-dropped',
      challenge: 'should-be-dropped',
      detail: 'Contact alice@example.com failed',
    });
    assert.equal(safeAudit.reasonCode, 'PASSKEY_ADDED');
    assert.equal('rawToken' in safeAudit, false);
    assert.equal('challenge' in safeAudit, false);
    assert.equal(String(safeAudit.detail).includes('alice@example.com'), false);
  });

  it('purges expired ceremonies, stale sessions, expired rate limits, and old recovery tombstones while keeping active data', async () => {
    const readiness = await checkDatabaseReadiness();
    assert.equal(readiness.database, 'connected');
    assert.equal(readiness.schema, 'ready');

    const db = await getDb();
    const now = new Date();
    const past = new Date(now.getTime() - 40 * 24 * 60 * 60 * 1000);
    const future = new Date(now.getTime() + 60 * 60 * 1000);

    const [user] = await db
      .insert(users)
      .values({
        handle: 'cleanup.user@example.com',
        webauthnUserId: crypto.randomBytes(32).toString('base64url'),
        displayName: 'Cleanup Test User',
      })
      .returning({ id: users.id });
    assert(user);

    await db.insert(webauthnChallenges).values([
      {
        challenge: crypto.randomBytes(16).toString('base64url'),
        ceremonyType: 'login',
        expiresAt: past,
      },
      {
        challenge: crypto.randomBytes(16).toString('base64url'),
        ceremonyType: 'login',
        expiresAt: future,
      },
    ]);

    const activeTokenHash = crypto.createHash('sha256').update('active-token').digest('hex');
    const expiredTokenHash = crypto.createHash('sha256').update('expired-token').digest('hex');
    await db.insert(opaqueSessions).values([
      {
        userId: user.id,
        tokenHash: expiredTokenHash,
        expiresAt: past,
        absoluteExpiresAt: past,
        revokedAt: past,
        ipHmac: 'a'.repeat(64),
        userAgentHash: 'b'.repeat(64),
      },
      {
        userId: user.id,
        tokenHash: activeTokenHash,
        expiresAt: future,
        absoluteExpiresAt: future,
        revokedAt: null,
        ipHmac: 'a'.repeat(64),
        userAgentHash: 'b'.repeat(64),
      },
    ]);

    await db.insert(rateLimitEvents).values([
      {
        bucketKey: 'old_bucket',
        action: 'login_options',
        actorHash: 'c'.repeat(64),
        attemptCount: 2,
        windowStart: past,
        expiresAt: past,
        blockedUntil: null,
      },
      {
        bucketKey: 'fresh_bucket',
        action: 'login_options',
        actorHash: 'c'.repeat(64),
        attemptCount: 1,
        windowStart: now,
        expiresAt: future,
        blockedUntil: null,
      },
    ]);

    const oldRecoveryHash = crypto.createHash('sha256').update('old-rec').digest('hex');
    const activeRecoveryHash = crypto.createHash('sha256').update('active-rec').digest('hex');
    await db.insert(recoveryCodes).values([
      {
        userId: user.id,
        codeHash: oldRecoveryHash,
        batchVersion: 1,
        usedAt: past,
      },
      {
        userId: user.id,
        codeHash: activeRecoveryHash,
        batchVersion: 1,
      },
    ]);

    const summary = await purgeExpiredSecurityRecords({ now });
    assert.equal(summary.deletedChallenges, 1);
    assert.equal(summary.deletedSessions, 1);
    assert.equal(summary.deletedRateLimits, 1);
    assert.equal(summary.deletedRecoveryCodes, 1);

    const remainingSessions = await db
      .select({ tokenHash: opaqueSessions.tokenHash })
      .from(opaqueSessions)
      .where(eq(opaqueSessions.userId, user.id));
    assert.deepEqual(
      remainingSessions.map((s) => s.tokenHash),
      [activeTokenHash],
    );
  });

  it('provides safe Next.js error boundaries without exposing stack traces or raw HTML sinks', () => {
    const srcRoot = path.resolve(process.cwd(), 'src');
    for (const rel of [
      'app/error.tsx',
      'app/global-error.tsx',
      'app/not-found.tsx',
      'proxy.ts',
      'app/api/ready/route.ts',
    ]) {
      const filePath = path.join(srcRoot, rel);
      assert(fs.existsSync(filePath), `Expected hardened file ${rel}`);
      const content = fs.readFileSync(filePath, 'utf8');
      assert.equal(content.includes('error.stack'), false, `${rel} must not expose error.stack`);
      assert.equal(
        content.includes('dangerouslySetInnerHTML'),
        false,
        `${rel} must not use dangerouslySetInnerHTML`,
      );
    }
  });
});
