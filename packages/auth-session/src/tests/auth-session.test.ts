import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  AUTH_SIGN_IN_PATH,
  AuthSessionError,
  assertServerRuntime,
  assertValidSameOriginCsrf,
  buildClearSessionCookieHeader,
  buildSessionSetCookieHeader,
  buildSignInRedirectLocation,
  COMPILER_BASE_PATH,
  guardCompilerRoute,
  hashSessionToken,
  isApprovedCompilerReturnUrl,
  parseSessionCookieHeader,
  requireAuthenticatedUser,
  requireRecentPasskeyVerification,
  requireRole,
  sanitizeCompilerReturnTo,
  SESSION_COOKIE_NAME,
  type SessionConfig,
  type SessionValidationStore,
  type StoredSessionRecord,
  validateServerSession,
} from '../index.ts';

const PROD_CONFIG: SessionConfig = {
  nodeEnv: 'production',
  authOrigin: 'https://app.example.com',
  sessionIdleTtlSeconds: 900,
  sessionAbsoluteTtlSeconds: 28_800,
  recentPasskeyMaxAgeSeconds: 300,
};

const DEV_CONFIG: SessionConfig = {
  nodeEnv: 'development',
  authOrigin: 'http://localhost:3000',
  sessionIdleTtlSeconds: 900,
  sessionAbsoluteTtlSeconds: 28_800,
  recentPasskeyMaxAgeSeconds: 300,
};

class InMemorySessionStore implements SessionValidationStore {
  public sessionsByHash = new Map<string, StoredSessionRecord & { revokedAt: Date | null }>();
  public touchedIds: string[] = [];

  seedSession(rawToken: string, overrides?: Partial<StoredSessionRecord>): StoredSessionRecord {
    const now = new Date('2026-12-04T10:00:00.000Z');
    const record: StoredSessionRecord = {
      sessionId: crypto.randomUUID(),
      userId: crypto.randomUUID(),
      userStatus: 'active',
      role: 'user',
      authTime: now,
      lastSeenAt: now,
      expiresAt: new Date(now.getTime() + 900_000),
      absoluteExpiresAt: new Date(now.getTime() + 28_800_000),
      revokedAt: null,
      ...overrides,
    };
    this.sessionsByHash.set(hashSessionToken(rawToken), record);
    return record;
  }

  revokeByToken(rawToken: string, when: Date): void {
    const hash = hashSessionToken(rawToken);
    const existing = this.sessionsByHash.get(hash);
    if (existing) {
      this.sessionsByHash.set(hash, { ...existing, revokedAt: when });
    }
  }

  async findSessionByTokenHash(tokenHash: string): Promise<StoredSessionRecord | null> {
    return this.sessionsByHash.get(tokenHash) ?? null;
  }

  async touchSession(sessionId: string, lastSeenAt: Date, nextExpiresAt: Date): Promise<void> {
    this.touchedIds.push(sessionId);
    for (const [hash, rec] of this.sessionsByHash.entries()) {
      if (rec.sessionId === sessionId && rec.revokedAt === null) {
        this.sessionsByHash.set(hash, { ...rec, lastSeenAt, expiresAt: nextExpiresAt });
      }
    }
  }
}

describe('@passkey-auth/auth-session Security Boundary Suite', () => {
  it('enforces single canonical __Host-session cookie attributes without Domain', () => {
    const token = crypto.randomBytes(32).toString('base64url');
    assert.equal(SESSION_COOKIE_NAME, '__Host-session');

    const prodSetCookie = buildSessionSetCookieHeader(token, 900, PROD_CONFIG);
    assert(prodSetCookie.startsWith(`__Host-session=${token}; `));
    assert(prodSetCookie.includes('Path=/'));
    assert(prodSetCookie.includes('HttpOnly'));
    assert(prodSetCookie.includes('SameSite=Lax'));
    assert(prodSetCookie.includes('Max-Age=900'));
    assert(prodSetCookie.includes('Secure'));
    assert.equal(/\bDomain=/i.test(prodSetCookie), false);

    const clearHeader = buildClearSessionCookieHeader(PROD_CONFIG);
    assert(clearHeader.startsWith('__Host-session=; '));
    assert(clearHeader.includes('Max-Age=0'));
    assert(clearHeader.includes('Secure'));
    assert.equal(/\bDomain=/i.test(clearHeader), false);

    // Local HTTP dev omits Secure while keeping HttpOnly, SameSite=Lax, Path=/ and no Domain
    const devSetCookie = buildSessionSetCookieHeader(token, 900, DEV_CONFIG);
    assert.equal(/\bSecure\b/i.test(devSetCookie), false);
    assert(devSetCookie.includes('HttpOnly'));
    assert.equal(/\bDomain=/i.test(devSetCookie), false);
  });

  it('rejects malformed, oversized, duplicate, JWT-like, and missing session cookies', async () => {
    assert.deepEqual(parseSessionCookieHeader(undefined), { status: 'missing' });
    assert.deepEqual(parseSessionCookieHeader('other=abc'), { status: 'missing' });

    const validToken = crypto.randomBytes(32).toString('base64url');
    assert.deepEqual(parseSessionCookieHeader(`foo=1; __Host-session=${validToken}; bar=2`), {
      status: 'valid',
      token: validToken,
    });

    assert.deepEqual(
      parseSessionCookieHeader(`__Host-session=${validToken}\r\nInjected: yes`),
      { status: 'malformed' },
    );

    const malformedHeaders = [
      '__Host-session=short',
      `__Host-session=${'a'.repeat(129)}`,
      '__Host-session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig', // JWT dots rejected
      `__Host-session="${validToken}"`, // quoted string rejected
      `__Host-session=${validToken}; __Host-session=${validToken}`, // duplicate cookie smuggling
      `pad=${'x'.repeat(8500)}; __Host-session=${validToken}`, // oversized header
    ];

    const store = new InMemorySessionStore();
    for (const header of malformedHeaders) {
      assert.deepEqual(parseSessionCookieHeader(header), { status: 'malformed' });
      const req = new Request('https://app.example.com/compiler/studio', {
        headers: { cookie: header },
      });
      await assert.rejects(
        () => requireAuthenticatedUser(req, { store, config: PROD_CONFIG }),
        (err: unknown) => err instanceof AuthSessionError && err.status === 401 && err.code === 'MALFORMED_COOKIE',
      );
    }
  });

  it('handles anonymous access cleanly with safe /auth/sign-in redirects', async () => {
    const store = new InMemorySessionStore();
    const anonReq = new Request('https://app.example.com/compiler/policies?tab=rules');

    await assert.rejects(
      () => requireAuthenticatedUser(anonReq, { store, config: PROD_CONFIG }),
      (err: unknown) => err instanceof AuthSessionError && err.status === 401 && err.code === 'UNAUTHENTICATED',
    );

    const outcome = await guardCompilerRoute(anonReq, { store, config: PROD_CONFIG });
    assert.equal(outcome.allowed, false);
    assert.equal(outcome.action, 'redirect');
    if (!outcome.allowed && outcome.action === 'redirect') {
      assert.equal(
        outcome.redirectLocation,
        '/auth/sign-in?returnTo=%2Fcompiler%2Fpolicies%3Ftab%3Drules',
      );
    }
  });

  it('grants valid session access with minimal typed AuthorizationContext and rotates sliding expiry', async () => {
    const store = new InMemorySessionStore();
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const authTime = new Date('2026-12-04T10:00:00.000Z');
    const now = new Date('2026-12-04T10:02:00.000Z');
    const seeded = store.seedSession(rawToken, { role: 'user', authTime });

    const req = new Request('https://app.example.com/compiler', {
      headers: { cookie: `__Host-session=${rawToken}` },
    });

    const validation = await validateServerSession(req, { store, config: PROD_CONFIG, now });
    assert.equal(validation.ok, true);
    if (validation.ok) {
      assert.equal(validation.context.userId, seeded.userId);
      assert.equal(validation.context.role, 'user');
      assert.equal(validation.context.sessionId, seeded.sessionId);
      assert.equal('email' in validation.context, false);
      assert.equal('tokenHash' in validation.context, false);
      assert.equal('publicKey' in validation.context, false);
      assert.equal(store.touchedIds.includes(seeded.sessionId), true);
      assert(validation.setCookieHeader.startsWith(`__Host-session=${rawToken};`));
    }

    const userCtx = await requireAuthenticatedUser(req, { store, config: PROD_CONFIG, now });
    assert.equal(userCtx.role, 'user');
  });

  it('denies expired sessions (idle and absolute), revoked sessions, and post-logout reuse', async () => {
    const store = new InMemorySessionStore();
    const baseTime = new Date('2026-12-04T10:00:00.000Z');

    // Idle expired
    const idleToken = crypto.randomBytes(32).toString('base64url');
    store.seedSession(idleToken, {
      authTime: baseTime,
      expiresAt: new Date(baseTime.getTime() + 60_000),
      absoluteExpiresAt: new Date(baseTime.getTime() + 3_600_000),
    });
    const afterIdle = new Date(baseTime.getTime() + 120_000);
    await assert.rejects(
      () =>
        requireAuthenticatedUser(
          new Request('https://app.example.com/compiler', {
            headers: { cookie: `__Host-session=${idleToken}` },
          }),
          { store, config: PROD_CONFIG, now: afterIdle },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'SESSION_EXPIRED',
    );

    // Absolute expired
    const absToken = crypto.randomBytes(32).toString('base64url');
    store.seedSession(absToken, {
      authTime: baseTime,
      expiresAt: new Date(baseTime.getTime() + 7_200_000),
      absoluteExpiresAt: new Date(baseTime.getTime() + 1_800_000),
    });
    const afterAbs = new Date(baseTime.getTime() + 2_000_000);
    await assert.rejects(
      () =>
        requireAuthenticatedUser(
          new Request('https://app.example.com/compiler', {
            headers: { cookie: `__Host-session=${absToken}` },
          }),
          { store, config: PROD_CONFIG, now: afterAbs },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'SESSION_EXPIRED',
    );

    // Logout / session revocation immediately denies access
    const sessionToken = crypto.randomBytes(32).toString('base64url');
    store.seedSession(sessionToken, { authTime: baseTime, role: 'admin' });
    const req = new Request('https://app.example.com/compiler/admin', {
      headers: { cookie: `__Host-session=${sessionToken}` },
    });

    const beforeLogout = await requireAuthenticatedUser(req, {
      store,
      config: PROD_CONFIG,
      now: baseTime,
    });
    assert.equal(beforeLogout.role, 'admin');

    store.revokeByToken(sessionToken, new Date(baseTime.getTime() + 10_000));
    await assert.rejects(
      () =>
        requireAuthenticatedUser(req, {
          store,
          config: PROD_CONFIG,
          now: new Date(baseTime.getTime() + 20_000),
        }),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'SESSION_REVOKED',
    );
    const guardAfterLogout = await guardCompilerRoute(req, {
      store,
      config: PROD_CONFIG,
      now: new Date(baseTime.getTime() + 20_000),
    });
    assert.equal(guardAfterLogout.allowed, false);
    if (!guardAfterLogout.allowed) {
      assert.equal(guardAfterLogout.action, 'redirect');
    }
  });

  it('enforces roles (user, admin) with strict default-deny on missing or unknown roles', async () => {
    const store = new InMemorySessionStore();
    const now = new Date('2026-12-04T10:00:00.000Z');

    const userToken = crypto.randomBytes(32).toString('base64url');
    store.seedSession(userToken, { role: 'user', authTime: now });
    const userReq = new Request('https://app.example.com/compiler', {
      headers: { cookie: `__Host-session=${userToken}` },
    });
    const userCtx = await requireAuthenticatedUser(userReq, { store, config: PROD_CONFIG, now });

    assert.equal(requireRole(userCtx, ['user', 'admin']).role, 'user');
    assert.throws(
      () => requireRole(userCtx, ['admin']),
      (err: unknown) => err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );
    assert.throws(
      () => requireRole(userCtx, []), // empty allowlist default-denies
      (err: unknown) => err instanceof AuthSessionError && err.status === 403 && err.code === 'FORBIDDEN',
    );

    // Unknown or missing roles in session store are rejected at authentication boundary
    for (const badRole of ['superuser', 'owner', '', null, undefined]) {
      const badToken = crypto.randomBytes(32).toString('base64url');
      store.seedSession(badToken, { role: badRole, authTime: now });
      await assert.rejects(
        () =>
          requireAuthenticatedUser(
            new Request('https://app.example.com/compiler', {
              headers: { cookie: `__Host-session=${badToken}` },
            }),
            { store, config: PROD_CONFIG, now },
          ),
        (err: unknown) =>
          err instanceof AuthSessionError && err.status === 401 && err.code === 'UNKNOWN_ROLE_DENIED',
      );
    }
  });

  it('enforces requireRecentPasskeyVerification window for sensitive compiler actions', () => {
    const authTime = new Date('2026-12-04T10:00:00.000Z');
    const ctx = {
      userId: crypto.randomUUID(),
      role: 'user' as const,
      sessionId: crypto.randomUUID(),
      authTime,
      expiresAt: new Date(authTime.getTime() + 900_000),
      absoluteExpiresAt: new Date(authTime.getTime() + 28_800_000),
    };

    // Within 5 minutes -> allowed
    assert.equal(
      requireRecentPasskeyVerification(ctx, 300, new Date(authTime.getTime() + 299_000)).sessionId,
      ctx.sessionId,
    );

    // Older than 5 minutes -> denied with 403 STEP_UP_REQUIRED
    assert.throws(
      () => requireRecentPasskeyVerification(ctx, 300, new Date(authTime.getTime() + 301_000)),
      (err: unknown) =>
        err instanceof AuthSessionError && err.status === 403 && err.code === 'STEP_UP_REQUIRED',
    );
  });

  it('blocks open-redirect attacks and allows only approved local /compiler/* return URLs', () => {
    assert.equal(COMPILER_BASE_PATH, '/compiler');
    assert.equal(AUTH_SIGN_IN_PATH, '/auth/sign-in');

    // Valid local /compiler paths
    assert.equal(sanitizeCompilerReturnTo('/compiler'), '/compiler');
    assert.equal(
      sanitizeCompilerReturnTo('/compiler/workspace?profile=strict'),
      '/compiler/workspace?profile=strict',
    );
    assert.equal(isApprovedCompilerReturnUrl('/compiler/policies/new'), true);

    // Strips sensitive token query parameters from approved return URLs
    assert.equal(
      sanitizeCompilerReturnTo('/compiler/workspace?token=secret&mode=fast&jwt=bad'),
      '/compiler/workspace?mode=fast',
    );

    const attacks = [
      'https://evil.example.com/compiler',
      'http://app.example.com/compiler',
      '//evil.example.com/compiler',
      '///evil.example.com/compiler',
      '/\\evil.example.com/compiler',
      '/%2f%2fevil.example.com/compiler',
      '/%5cevil.example.com/compiler',
      '/compiler/%2e%2e/auth/logout',
      '/compiler/%252f/evil',
      '/compiler@evil.example.com',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      '/auth/logout',
      '/admin/secrets',
      '/compiler\nX-Injected: true',
    ];

    for (const attack of attacks) {
      assert.equal(isApprovedCompilerReturnUrl(attack), false, `Expected reject for ${attack}`);
      assert.equal(sanitizeCompilerReturnTo(attack), '/compiler');
      assert.equal(buildSignInRedirectLocation(attack), '/auth/sign-in');
    }
  });

  it('enforces single-origin CSRF checks on state-changing requests and fails closed in browser contexts', () => {
    assert.doesNotThrow(() =>
      assertValidSameOriginCsrf(
        new Request('https://app.example.com/compiler/api/pipeline/compile', {
          method: 'POST',
          headers: {
            origin: 'https://app.example.com',
            'sec-fetch-site': 'same-origin',
            'content-type': 'application/json',
          },
        }),
        PROD_CONFIG,
        { requireJsonContentType: true },
      ),
    );

    const invalidRequests = [
      new Request('https://app.example.com/compiler/api/pipeline/compile', {
        method: 'POST',
        headers: { origin: 'https://evil.example.com', 'content-type': 'application/json' },
      }),
      new Request('https://app.example.com/compiler/api/pipeline/compile', {
        method: 'DELETE',
        headers: { origin: 'https://app.example.com', 'sec-fetch-site': 'cross-site' },
      }),
      new Request('https://app.example.com/compiler/api/pipeline/compile', {
        method: 'PATCH',
      }),
    ];

    for (const badReq of invalidRequests) {
      assert.throws(
        () => assertValidSameOriginCsrf(badReq, PROD_CONFIG),
        (err: unknown) => err instanceof AuthSessionError && err.status === 403 && err.code === 'ORIGIN_FORBIDDEN',
      );
    }

    assert.throws(
      () =>
        assertValidSameOriginCsrf(
          new Request('https://app.example.com/compiler/api/pipeline/compile', {
            method: 'POST',
            headers: {
              origin: 'https://app.example.com',
              'content-type': 'application/x-www-form-urlencoded',
            },
          }),
          PROD_CONFIG,
          { requireJsonContentType: true },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.status === 400 && err.code === 'INVALID_CONTENT_TYPE',
    );

    // Fail-closed server-only runtime check
    const g = globalThis as { window?: unknown };
    const prev = g.window;
    g.window = {};
    try {
      assert.throws(
        () => assertServerRuntime(),
        (err: unknown) =>
          err instanceof AuthSessionError && err.status === 403 && err.code === 'SERVER_RUNTIME_REQUIRED',
      );
    } finally {
      if (prev === undefined) {
        delete g.window;
      } else {
        g.window = prev;
      }
    }
  });

  it('contains zero WebAuthn/passkey ceremony code inside packages/auth-session', () => {
    const pkgSrc = path.resolve(process.cwd(), 'src');
    const files = fs.readdirSync(pkgSrc).filter((f) => f.endsWith('.ts'));
    for (const file of files) {
      const text = fs.readFileSync(path.join(pkgSrc, file), 'utf8');
      assert.equal(text.includes('@simplewebauthn'), false, `${file} must not contain WebAuthn code`);
      assert.equal(/\blocalStorage\b|\bsessionStorage\b/.test(text), false);
    }
  });
});
