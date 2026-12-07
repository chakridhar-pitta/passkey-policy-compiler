import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import type { AuthenticationResponseJSON, CredentialDeviceType } from '@simplewebauthn/server';
import type { SafeAuditEventInput } from '../lib/audit/logger.ts';
import {
  buildRateLimitHeaders,
  LOGIN_OPTIONS_RATE_LIMIT,
  LOGIN_VERIFY_RATE_LIMIT,
  type RateLimitPolicy,
  type RateLimitResult,
  type RateLimitStore,
} from '../lib/rate-limit/limiter.ts';
import {
  buildSessionSetCookieHeader,
  extractSessionTokenFromRequest,
  hashSessionToken,
} from '../lib/session/session-cookie.ts';
import {
  logoutAuthenticatedSession,
  resolveAuthenticatedSession,
} from '../lib/session/session-service.ts';
import type { ActiveSessionRecord, SessionRepository } from '../lib/session/session-types.ts';
import {
  createPasskeyLoginOptions,
  LoginServiceError,
  verifyPasskeyLogin,
} from '../lib/webauthn/login-service.ts';
import type {
  CompleteLoginInput,
  LoginRepository,
  StoredCredentialWithUser,
  StoredLoginChallenge,
} from '../lib/webauthn/login-types.ts';

const PROD_ENV = {
  NODE_ENV: 'production' as const,
  AUTH_ORIGIN: 'https://auth.example.com',
  AUTH_RP_ID: 'auth.example.com',
  AUDIT_HASH_KEY: 'test-only-fedcba9876543210fedcba9876543210',
  SESSION_IDLE_TTL_SECONDS: 900,
  SESSION_ABSOLUTE_TTL_SECONDS: 3600,
};

const DEV_ENV = {
  NODE_ENV: 'development' as const,
  AUTH_ORIGIN: 'http://localhost:3000',
  AUTH_RP_ID: 'localhost',
  AUDIT_HASH_KEY: 'test-only-fedcba9876543210fedcba9876543210',
  SESSION_IDLE_TTL_SECONDS: 900,
  SESSION_ABSOLUTE_TTL_SECONDS: 3600,
};

function encodeCborBytes(bytes: Buffer): Buffer {
  return Buffer.concat([Buffer.from([0x58, bytes.length]), bytes]);
}

function generateCredentialFixture(opts?: {
  deviceType?: CredentialDeviceType;
  backedUp?: boolean;
  signCount?: number;
  revoked?: boolean;
}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  assert(typeof jwk.x === 'string' && typeof jwk.y === 'string');

  const xBytes = Buffer.from(jwk.x, 'base64url');
  const yBytes = Buffer.from(jwk.y, 'base64url');
  const cosePublicKey = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
    encodeCborBytes(xBytes),
    Buffer.from([0x22]),
    encodeCborBytes(yBytes),
  ]);

  const userId = crypto.randomUUID();
  const webauthnUserId = crypto.randomBytes(32).toString('base64url');
  const credentialId = crypto.randomBytes(32).toString('base64url');
  const credentialRecordId = crypto.randomUUID();

  return {
    privateKey,
    revoked: opts?.revoked ?? false,
    credential: {
      credentialRecordId,
      credentialId,
      publicKey: cosePublicKey,
      signCount: opts?.signCount ?? 0,
      transports: ['internal', 'hybrid'] as ('internal' | 'hybrid')[],
      deviceType: opts?.deviceType ?? 'multiDevice',
      backedUp: opts?.backedUp ?? true,
      user: {
        id: userId,
        handle: 'alice@example.com',
        displayName: 'Alice',
        webauthnUserId,
        status: 'active',
      },
    } satisfies StoredCredentialWithUser,
  };
}

function createSignedAssertion(opts: {
  challenge: string;
  credentialId: string;
  userHandle?: string;
  privateKey: crypto.KeyObject;
  rpId?: string;
  origin?: string;
  userVerified?: boolean;
  counter?: number;
  backedUp?: boolean;
  deviceType?: CredentialDeviceType;
  tamperSignature?: boolean;
}): AuthenticationResponseJSON {
  const rpIdHash = crypto
    .createHash('sha256')
    .update(opts.rpId ?? PROD_ENV.AUTH_RP_ID)
    .digest();

  const flags =
    0x01 | // UP
    ((opts.userVerified ?? true) ? 0x04 : 0x00) |
    ((opts.deviceType ?? 'multiDevice') === 'multiDevice' ? 0x08 : 0x00) |
    ((opts.backedUp ?? true) ? 0x10 : 0x00);

  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(opts.counter ?? 0, 0);

  const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), counterBuf]);
  const clientDataBuf = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: opts.challenge,
      origin: opts.origin ?? PROD_ENV.AUTH_ORIGIN,
      crossOrigin: false,
    }),
    'utf8',
  );
  const clientDataHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signatureBase = Buffer.concat([authData, clientDataHash]);
  const signature = Buffer.from(crypto.sign('sha256', signatureBase, opts.privateKey));

  if (opts.tamperSignature && signature.length > 0) {
    signature[signature.length - 1] = (signature[signature.length - 1] ?? 0) ^ 0xff;
  }

  return {
    id: opts.credentialId,
    rawId: opts.credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    response: {
      clientDataJSON: clientDataBuf.toString('base64url'),
      authenticatorData: authData.toString('base64url'),
      signature: signature.toString('base64url'),
      ...(opts.userHandle !== undefined ? { userHandle: opts.userHandle } : {}),
    },
  };
}

class InMemoryRateLimiter implements RateLimitStore {
  private buckets = new Map<
    string,
    { count: number; windowStart: Date; expiresAt: Date; blockedUntil: Date | null }
  >();

  async consume(
    bucketKey: string,
    _actorHash: string,
    policy: RateLimitPolicy,
    now: Date,
  ): Promise<RateLimitResult> {
    const existing = this.buckets.get(bucketKey);
    const nowMs = now.getTime();
    const windowMs = policy.windowSeconds * 1000;
    const blockMs = policy.blockSeconds * 1000;

    if (!existing || (existing.blockedUntil === null && existing.expiresAt.getTime() <= nowMs)) {
      const expiresAt = new Date(nowMs + windowMs);
      this.buckets.set(bucketKey, {
        count: 1,
        windowStart: now,
        expiresAt,
        blockedUntil: null,
      });
      return {
        allowed: true,
        limit: policy.maxAttempts,
        remaining: policy.maxAttempts - 1,
        resetAtEpochSeconds: Math.ceil(expiresAt.getTime() / 1000),
        retryAfterSeconds: 0,
      };
    }

    if (existing.blockedUntil && existing.blockedUntil.getTime() > nowMs) {
      return {
        allowed: false,
        limit: policy.maxAttempts,
        remaining: 0,
        resetAtEpochSeconds: Math.ceil(existing.blockedUntil.getTime() / 1000),
        retryAfterSeconds: Math.ceil((existing.blockedUntil.getTime() - nowMs) / 1000),
      };
    }

    existing.count += 1;
    if (existing.count > policy.maxAttempts) {
      existing.blockedUntil = new Date(nowMs + blockMs);
      return {
        allowed: false,
        limit: policy.maxAttempts,
        remaining: 0,
        resetAtEpochSeconds: Math.ceil(existing.blockedUntil.getTime() / 1000),
        retryAfterSeconds: Math.ceil(blockMs / 1000),
      };
    }

    return {
      allowed: true,
      limit: policy.maxAttempts,
      remaining: policy.maxAttempts - existing.count,
      resetAtEpochSeconds: Math.ceil(existing.expiresAt.getTime() / 1000),
      retryAfterSeconds: 0,
    };
  }
}

class InMemoryAuthStore implements LoginRepository, SessionRepository {
  public credentials = new Map<string, { data: StoredCredentialWithUser; revoked: boolean }>();
  public challenges = new Map<string, StoredLoginChallenge>();
  public sessionsByHash = new Map<string, ActiveSessionRecord>();
  public audits: SafeAuditEventInput[] = [];

  addCredential(cred: StoredCredentialWithUser, revoked = false): void {
    this.credentials.set(cred.credentialId, { data: cred, revoked });
  }

  async findActiveCredentialsByHandle(handle: string) {
    return [...this.credentials.values()]
      .filter((entry) => !entry.revoked && entry.data.user.handle === handle)
      .map((entry) => ({ id: entry.data.credentialId, transports: entry.data.transports }));
  }

  async createLoginChallenge(input: { challenge: string; expiresAt: Date }) {
    const id = crypto.randomUUID();
    this.challenges.set(id, {
      id,
      challenge: input.challenge,
      ceremonyType: 'login',
      userId: null,
      expiresAt: input.expiresAt,
      consumedAt: null,
    });
    return { id };
  }

  async consumeLoginChallenge(challengeId: string, now: Date) {
    const row = this.challenges.get(challengeId);
    if (!row || row.ceremonyType !== 'login' || row.consumedAt !== null) {
      return null;
    }
    if (row.expiresAt.getTime() <= now.getTime()) {
      return null;
    }
    row.consumedAt = now;
    return row;
  }

  async findActiveCredentialById(credentialId: string) {
    const entry = this.credentials.get(credentialId);
    if (!entry || entry.revoked) {
      return null;
    }
    return entry.data;
  }

  async completeAuthenticatedLogin(input: CompleteLoginInput): Promise<{ sessionId: string }> {
    const cred = [...this.credentials.values()].find(
      (c) => c.data.credentialRecordId === input.credentialRecordId,
    );
    assert(cred);
    cred.data.signCount = input.nextSignCount;
    cred.data.deviceType = input.deviceType;
    cred.data.backedUp = input.backedUp;

    if (input.priorTokenHash) {
      const prior = this.sessionsByHash.get(input.priorTokenHash);
      if (prior && prior.revokedAt === null) {
        prior.revokedAt = input.authTime;
      }
    }

    const sessionId = crypto.randomUUID();
    this.sessionsByHash.set(input.newTokenHash, {
      sessionId,
      userId: input.userId,
      handle: cred.data.user.handle,
      displayName: cred.data.user.displayName,
      userStatus: cred.data.user.status,
      authTime: input.authTime,
      lastSeenAt: input.authTime,
      expiresAt: input.expiresAt,
      absoluteExpiresAt: input.absoluteExpiresAt,
      revokedAt: null,
    });

    this.audits.push({
      userId: input.userId,
      eventType: 'LOGIN_SUCCESS',
      outcome: 'success',
      credentialId: input.credentialRecordId,
      sessionId,
      requestId: input.requestId,
      ipHmac: input.ipHmac,
    });

    if (input.counterAnomaly) {
      this.audits.push({
        userId: input.userId,
        eventType: 'PASSKEY_COUNTER_ANOMALY',
        outcome: 'success',
        credentialId: input.credentialRecordId,
        sessionId,
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: { ...input.counterAnomaly },
      });
    }

    return { sessionId };
  }

  async findSessionByTokenHash(tokenHash: string) {
    return this.sessionsByHash.get(tokenHash) ?? null;
  }

  async touchSession(sessionId: string, lastSeenAt: Date, expiresAt: Date) {
    for (const session of this.sessionsByHash.values()) {
      if (session.sessionId === sessionId && session.revokedAt === null) {
        session.lastSeenAt = lastSeenAt;
        session.expiresAt = expiresAt;
      }
    }
  }

  async revokeSessionByTokenHash(tokenHash: string, revokedAt: Date) {
    const session = this.sessionsByHash.get(tokenHash);
    if (!session || session.revokedAt !== null) {
      return null;
    }
    session.revokedAt = revokedAt;
    return { sessionId: session.sessionId, userId: session.userId };
  }

  async recordAuditEvent(event: SafeAuditEventInput) {
    this.audits.push(event);
  }
}

function extractRawTokenFromSetCookie(setCookie: string): string {
  const firstSegment = setCookie.split(';')[0] ?? '';
  const eq = firstSegment.indexOf('=');
  assert(eq > 0);
  return firstSegment.slice(eq + 1);
}

describe('Passwordless Passkey Sign-In & Opaque Sessions', () => {
  it('supports usernameless login, rotates sessions, validates cookies, and revokes on logout', async () => {
    const store = new InMemoryAuthStore();
    const rateLimiter = new InMemoryRateLimiter();
    const fixture = generateCredentialFixture({ signCount: 1 });
    store.addCredential(fixture.credential);

    const loginDeps = { repo: store, rateLimiter, env: PROD_ENV };
    const sessionDeps = { repo: store, env: PROD_ENV };
    const ctxBase = {
      requestId: crypto.randomUUID(),
      ipHmac: 'b'.repeat(64),
      userAgent: 'TestBrowser/1.0',
      priorSessionToken: null,
    };

    const t0 = new Date('2026-12-04T00:00:00.000Z');

    // 1. Primary usernameless login options omits allowCredentials & requires UV
    const opts1 = await createPasskeyLoginOptions(loginDeps, {}, { ...ctxBase, now: t0 });
    assert.equal(opts1.options.allowCredentials, undefined);
    assert.equal(opts1.options.userVerification, 'required');
    assert.equal(opts1.options.rpId, PROD_ENV.AUTH_RP_ID);

    // 2. Verify assertion & mint hashed opaque session cookie
    const assertion1 = createSignedAssertion({
      challenge: opts1.options.challenge,
      credentialId: fixture.credential.credentialId,
      userHandle: fixture.credential.user.webauthnUserId,
      privateKey: fixture.privateKey,
      counter: 2,
    });

    const login1 = await verifyPasskeyLogin(
      loginDeps,
      { challengeId: opts1.challengeId, response: assertion1 },
      { ...ctxBase, now: t0 },
    );

    assert.equal(login1.user.email, 'alice@example.com');
    assert.equal(fixture.credential.signCount, 2);

    const token1 = extractRawTokenFromSetCookie(login1.setCookieHeader);
    assert(token1.length >= 43);
    assert.equal(store.sessionsByHash.has(token1), false, 'Raw session token must never be stored');
    assert.equal(store.sessionsByHash.has(hashSessionToken(token1)), true);

    // 3. Validate session via Cookie header + sliding TTL
    const t1 = new Date('2026-12-04T00:05:00.000Z');
    const sessionReq1 = new Request('https://auth.example.com/api/auth/session', {
      headers: { cookie: `__Host-session=${token1}` },
    });
    const resolved1 = await resolveAuthenticatedSession(sessionDeps, sessionReq1, t1);
    assert(resolved1);
    assert.equal(resolved1.user.email, 'alice@example.com');
    assert.equal(resolved1.session.expiresAt, '2026-12-04T00:20:00.000Z');

    // 4. Re-authenticating rotates session and revokes prior session
    const opts2 = await createPasskeyLoginOptions(loginDeps, {}, { ...ctxBase, now: t1 });
    const assertion2 = createSignedAssertion({
      challenge: opts2.options.challenge,
      credentialId: fixture.credential.credentialId,
      userHandle: fixture.credential.user.webauthnUserId,
      privateKey: fixture.privateKey,
      counter: 3,
    });
    const login2 = await verifyPasskeyLogin(
      loginDeps,
      { challengeId: opts2.challengeId, response: assertion2 },
      { ...ctxBase, priorSessionToken: token1, now: t1 },
    );
    const token2 = extractRawTokenFromSetCookie(login2.setCookieHeader);
    assert.notEqual(token2, token1);
    assert.equal(
      await resolveAuthenticatedSession(sessionDeps, sessionReq1, t1),
      null,
      'Prior rotated session must be revoked',
    );

    // 5. Logout revokes active session and logs LOGOUT audit event
    const logoutReq = new Request('https://auth.example.com/api/auth/logout', {
      method: 'POST',
      headers: { cookie: `__Host-session=${token2}` },
    });
    const logoutRes = await logoutAuthenticatedSession(sessionDeps, logoutReq, {
      requestId: crypto.randomUUID(),
      ipHmac: ctxBase.ipHmac,
      now: t1,
    });
    assert.equal(logoutRes.revoked, true);
    assert(logoutRes.clearCookieHeader.includes('Max-Age=0'));
    assert.equal(
      store.audits.some((a) => a.eventType === 'LOGOUT'),
      true,
    );

    const afterLogout = await resolveAuthenticatedSession(sessionDeps, logoutReq, t1);
    assert.equal(afterLogout, null, 'Revoked session must not authenticate');
  });

  it('rejects invalid signatures, expired/reused challenges, and unknown/revoked credentials', async () => {
    const store = new InMemoryAuthStore();
    const rateLimiter = new InMemoryRateLimiter();
    const fixture = generateCredentialFixture();
    store.addCredential(fixture.credential);

    const loginDeps = { repo: store, rateLimiter, env: PROD_ENV };
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'c'.repeat(64),
      userAgent: 'TestBrowser/1.0',
      priorSessionToken: null,
    };

    // Invalid signature
    const optsSig = await createPasskeyLoginOptions(loginDeps, {}, ctx);
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          loginDeps,
          {
            challengeId: optsSig.challengeId,
            response: createSignedAssertion({
              challenge: optsSig.options.challenge,
              credentialId: fixture.credential.credentialId,
              userHandle: fixture.credential.user.webauthnUserId,
              privateKey: fixture.privateKey,
              tamperSignature: true,
            }),
          },
          ctx,
        ),
      (err: unknown) => err instanceof LoginServiceError && err.status === 401,
    );

    // Reusing consumed challenge fails
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          loginDeps,
          {
            challengeId: optsSig.challengeId,
            response: createSignedAssertion({
              challenge: optsSig.options.challenge,
              credentialId: fixture.credential.credentialId,
              userHandle: fixture.credential.user.webauthnUserId,
              privateKey: fixture.privateKey,
            }),
          },
          ctx,
        ),
      (err: unknown) => err instanceof LoginServiceError && err.status === 401,
    );

    // Expired challenge fails
    const tIssued = new Date('2026-12-04T00:00:00.000Z');
    const tExpired = new Date('2026-12-04T00:05:00.000Z');
    const optsExp = await createPasskeyLoginOptions(loginDeps, {}, { ...ctx, now: tIssued });
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          loginDeps,
          {
            challengeId: optsExp.challengeId,
            response: createSignedAssertion({
              challenge: optsExp.options.challenge,
              credentialId: fixture.credential.credentialId,
              userHandle: fixture.credential.user.webauthnUserId,
              privateKey: fixture.privateKey,
            }),
          },
          { ...ctx, now: tExpired },
        ),
      (err: unknown) => err instanceof LoginServiceError && err.status === 401,
    );

    // Unknown credential fails
    const optsUnknown = await createPasskeyLoginOptions(loginDeps, {}, ctx);
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          loginDeps,
          {
            challengeId: optsUnknown.challengeId,
            response: createSignedAssertion({
              challenge: optsUnknown.options.challenge,
              credentialId: crypto.randomBytes(32).toString('base64url'),
              privateKey: fixture.privateKey,
            }),
          },
          ctx,
        ),
      (err: unknown) => err instanceof LoginServiceError && err.status === 401,
    );

    // Revoked credential fails
    const revokedFixture = generateCredentialFixture({ revoked: true });
    store.addCredential(revokedFixture.credential, true);
    const optsRev = await createPasskeyLoginOptions(loginDeps, {}, ctx);
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          loginDeps,
          {
            challengeId: optsRev.challengeId,
            response: createSignedAssertion({
              challenge: optsRev.options.challenge,
              credentialId: revokedFixture.credential.credentialId,
              privateKey: revokedFixture.privateKey,
            }),
          },
          ctx,
        ),
      (err: unknown) => err instanceof LoginServiceError && err.status === 401,
    );

    assert.equal(store.sessionsByHash.size, 0);
  });

  it('enforces idle and absolute session expiry and strict cookie flags', async () => {
    const prodCookie = buildSessionSetCookieHeader('a'.repeat(43), 900, PROD_ENV);
    assert(prodCookie.startsWith('__Host-session='));
    assert(prodCookie.includes('HttpOnly'));
    assert(prodCookie.includes('Secure'));
    assert(prodCookie.includes('SameSite=Lax'));
    assert(prodCookie.includes('Path=/'));

    const devCookie = buildSessionSetCookieHeader('a'.repeat(43), 900, DEV_ENV);
    assert(devCookie.startsWith('passkey_session='));
    assert(devCookie.includes('HttpOnly'));
    assert(devCookie.includes('SameSite=Lax'));
    assert.equal(devCookie.includes('Secure'), false);

    // Test idle & absolute expiration
    const store = new InMemoryAuthStore();
    const rateLimiter = new InMemoryRateLimiter();
    const fixture = generateCredentialFixture();
    store.addCredential(fixture.credential);

    const t0 = new Date('2026-12-04T00:00:00.000Z');
    const loginDeps = { repo: store, rateLimiter, env: PROD_ENV };
    const sessionDeps = { repo: store, env: PROD_ENV };
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'd'.repeat(64),
      userAgent: 'TestBrowser/1.0',
      priorSessionToken: null,
      now: t0,
    };

    const opts = await createPasskeyLoginOptions(loginDeps, {}, ctx);
    const login = await verifyPasskeyLogin(
      loginDeps,
      {
        challengeId: opts.challengeId,
        response: createSignedAssertion({
          challenge: opts.options.challenge,
          credentialId: fixture.credential.credentialId,
          userHandle: fixture.credential.user.webauthnUserId,
          privateKey: fixture.privateKey,
        }),
      },
      ctx,
    );
    const token = extractRawTokenFromSetCookie(login.setCookieHeader);
    const req = new Request('https://auth.example.com/api/auth/session', {
      headers: { cookie: `__Host-session=${token}` },
    });
    assert.equal(extractSessionTokenFromRequest(req, PROD_ENV), token);

    // Idle expired after > 900s without activity
    const afterIdle = new Date(t0.getTime() + 901_000);
    assert.equal(await resolveAuthenticatedSession(sessionDeps, req, afterIdle), null);

    // Absolute expiry blocks session even if touched earlier
    const optsAbs = await createPasskeyLoginOptions(loginDeps, {}, ctx);
    const loginAbs = await verifyPasskeyLogin(
      loginDeps,
      {
        challengeId: optsAbs.challengeId,
        response: createSignedAssertion({
          challenge: optsAbs.options.challenge,
          credentialId: fixture.credential.credentialId,
          userHandle: fixture.credential.user.webauthnUserId,
          privateKey: fixture.privateKey,
        }),
      },
      ctx,
    );
    const tokenAbs = extractRawTokenFromSetCookie(loginAbs.setCookieHeader);
    const reqAbs = new Request('https://auth.example.com/api/auth/session', {
      headers: { cookie: `__Host-session=${tokenAbs}` },
    });
    const afterAbs = new Date(t0.getTime() + 3601_000);
    assert.equal(await resolveAuthenticatedSession(sessionDeps, reqAbs, afterAbs), null);
  });

  it('handles synced passkey counter regressions without lockout while rejecting single-device regressions', async () => {
    const store = new InMemoryAuthStore();
    const rateLimiter = new InMemoryRateLimiter();
    const synced = generateCredentialFixture({
      deviceType: 'multiDevice',
      backedUp: true,
      signCount: 10,
    });
    const hardware = generateCredentialFixture({
      deviceType: 'singleDevice',
      backedUp: false,
      signCount: 10,
    });
    store.addCredential(synced.credential);
    store.addCredential(hardware.credential);

    const deps = { repo: store, rateLimiter, env: PROD_ENV };
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'e'.repeat(64),
      userAgent: 'TestBrowser/1.0',
      priorSessionToken: null,
    };

    // Synced passkey reporting counter=0 does not lock out, preserves signCount=10, and logs anomaly
    const optsSynced = await createPasskeyLoginOptions(deps, {}, ctx);
    const resSynced = await verifyPasskeyLogin(
      deps,
      {
        challengeId: optsSynced.challengeId,
        response: createSignedAssertion({
          challenge: optsSynced.options.challenge,
          credentialId: synced.credential.credentialId,
          userHandle: synced.credential.user.webauthnUserId,
          privateKey: synced.privateKey,
          deviceType: 'multiDevice',
          backedUp: true,
          counter: 0,
        }),
      },
      ctx,
    );
    assert.equal(resSynced.user.email, 'alice@example.com');
    assert.equal(synced.credential.signCount, 10);
    assert.equal(
      store.audits.some(
        (a) => a.eventType === 'PASSKEY_COUNTER_ANOMALY' && a.outcome === 'success',
      ),
      true,
    );

    // Single-device hardware authenticator reporting counter=4 (< 10) is rejected and logged
    const optsHw = await createPasskeyLoginOptions(deps, {}, ctx);
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          deps,
          {
            challengeId: optsHw.challengeId,
            response: createSignedAssertion({
              challenge: optsHw.options.challenge,
              credentialId: hardware.credential.credentialId,
              userHandle: hardware.credential.user.webauthnUserId,
              privateKey: hardware.privateKey,
              deviceType: 'singleDevice',
              backedUp: false,
              counter: 4,
            }),
          },
          ctx,
        ),
      (err: unknown) => err instanceof LoginServiceError && err.status === 401,
    );
    assert.equal(
      store.audits.some(
        (a) => a.eventType === 'PASSKEY_COUNTER_ANOMALY' && a.outcome === 'failure',
      ),
      true,
    );
  });

  it('enforces rate limiting on login options and verification endpoints', async () => {
    const store = new InMemoryAuthStore();
    const rateLimiter = new InMemoryRateLimiter();
    const deps = { repo: store, rateLimiter, env: PROD_ENV };
    const t0 = new Date('2026-12-04T00:00:00.000Z');
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'f'.repeat(64),
      userAgent: 'TestBrowser/1.0',
      priorSessionToken: null,
      now: t0,
    };

    for (let i = 0; i < LOGIN_OPTIONS_RATE_LIMIT.maxAttempts; i++) {
      await createPasskeyLoginOptions(deps, {}, ctx);
    }

    await assert.rejects(
      () => createPasskeyLoginOptions(deps, {}, ctx),
      (err: unknown) => {
        if (!(err instanceof LoginServiceError) || err.status !== 429 || !err.rateLimit) {
          return false;
        }
        const headers = buildRateLimitHeaders(err.rateLimit);
        assert.equal(headers['X-RateLimit-Remaining'], '0');
        assert(Number(headers['Retry-After']) > 0);
        return true;
      },
    );

    for (let i = 0; i < LOGIN_VERIFY_RATE_LIMIT.maxAttempts; i++) {
      await assert.rejects(() => verifyPasskeyLogin(deps, {}, ctx));
    }

    await assert.rejects(
      () => verifyPasskeyLogin(deps, {}, ctx),
      (err: unknown) => err instanceof LoginServiceError && err.status === 429,
    );
    assert.equal(
      store.audits.some((a) => a.eventType === 'RATE_LIMIT_TRIGGERED' && a.outcome === 'blocked'),
      true,
    );
  });
});
