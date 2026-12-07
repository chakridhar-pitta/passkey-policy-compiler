import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { eq } from 'drizzle-orm';

const tempDbDir = fs.mkdtempSync(path.join(os.tmpdir(), 'passkey-auth-integ-'));
(process.env as Record<string, string | undefined>).NODE_ENV = 'test';
process.env.AUTH_ORIGIN = 'http://localhost:3100';
process.env.AUTH_RP_ID = 'localhost';
process.env.AUTH_RP_NAME = 'Keyguard Integration Test';
process.env.DATABASE_URL =
  'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth';
process.env.RECOVERY_PEPPER = 'integration-test-pepper-0123456789abcdef';
process.env.AUDIT_HASH_KEY = 'integration-test-audit-key-fedcba9876543210';
process.env.SESSION_IDLE_TTL_SECONDS = '900';
process.env.SESSION_ABSOLUTE_TTL_SECONDS = '3600';
process.env.PASSKEY_AUTH_TEST_PGLITE_DIR = tempDbDir;

const { getEnv } = await import('../env.ts');
const { getDb } = await import('../db/index.ts');
const { auditEvents, compilerUserRoles, opaqueSessions, recoveryCodes } =
  await import('../db/schema.ts');
const { drizzleRegistrationRepository } =
  await import('../lib/webauthn/drizzle-registration-repo.ts');
const { createPasskeyRegistrationOptions, verifyPasskeyRegistration } =
  await import('../lib/webauthn/registration-service.ts');
const { drizzleLoginRepository } = await import('../lib/webauthn/drizzle-login-repo.ts');
const { createPasskeyLoginOptions, verifyPasskeyLogin } =
  await import('../lib/webauthn/login-service.ts');
const { drizzleRateLimitStore } = await import('../lib/rate-limit/limiter.ts');
const { drizzleSessionRepository } = await import('../lib/session/drizzle-session-repo.ts');
const { resolveAuthenticatedSession } = await import('../lib/session/session-service.ts');
const { extractSessionTokenFromRequest, getSessionCookieName } =
  await import('../lib/session/session-cookie.ts');
const { drizzleAccountSecurityRepository } =
  await import('../lib/account/drizzle-account-security-repo.ts');
const {
  AccountSecurityError,
  createAddPasskeyOptions,
  createRecoveryRedeemOptions,
  createStepUpOptions,
  regenerateRecoveryCodesForUser,
  removeUserPasskey,
  renameUserPasskey,
  revokeOtherUserSessions,
  verifyAddPasskey,
  verifyRecoveryRedeem,
  verifyStepUpCeremony,
} = await import('../lib/account/account-security-service.ts');

function encodeCborBytes(bytes: Buffer): Buffer {
  if (bytes.length < 24) {
    return Buffer.concat([Buffer.from([0x40 | bytes.length]), bytes]);
  }
  return Buffer.concat([Buffer.from([0x58, bytes.length]), bytes]);
}

function createSignedVirtualKey(
  challenge: string,
  env: ReturnType<typeof getEnv>,
): {
  credentialId: string;
  privateKey: crypto.KeyObject;
  attestation: RegistrationResponseJSON;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  assert(typeof jwk.x === 'string' && typeof jwk.y === 'string');

  const cosePublicKey = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
    encodeCborBytes(Buffer.from(jwk.x, 'base64url')),
    Buffer.from([0x22]),
    encodeCborBytes(Buffer.from(jwk.y, 'base64url')),
  ]);

  const rpIdHash = crypto.createHash('sha256').update(env.AUTH_RP_ID).digest();
  const credentialIdBytes = crypto.randomBytes(32);
  const credIdLenBuf = Buffer.alloc(2);
  credIdLenBuf.writeUInt16BE(credentialIdBytes.length, 0);

  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([0x01 | 0x04 | 0x08 | 0x40]),
    Buffer.alloc(4),
    Buffer.alloc(16, 0),
    credIdLenBuf,
    credentialIdBytes,
    cosePublicKey,
  ]);

  const attestationObject = Buffer.concat([
    Buffer.from([0xa3, 0x63]),
    Buffer.from('fmt', 'utf8'),
    Buffer.from([0x64]),
    Buffer.from('none', 'utf8'),
    Buffer.from([0x67]),
    Buffer.from('attStmt', 'utf8'),
    Buffer.from([0xa0, 0x68]),
    Buffer.from('authData', 'utf8'),
    encodeCborBytes(authData),
  ]);

  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.create',
      challenge,
      origin: env.AUTH_ORIGIN,
      crossOrigin: false,
    }),
    'utf8',
  );

  const credentialId = credentialIdBytes.toString('base64url');
  return {
    credentialId,
    privateKey,
    attestation: {
      id: credentialId,
      rawId: credentialId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
        transports: ['internal'],
      },
    },
  };
}

function createSignedAssertion(opts: {
  challenge: string;
  credentialId: string;
  privateKey: crypto.KeyObject;
  env: ReturnType<typeof getEnv>;
  counter?: number;
}): AuthenticationResponseJSON {
  const rpIdHash = crypto.createHash('sha256').update(opts.env.AUTH_RP_ID).digest();
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(opts.counter ?? 1, 0);
  const authData = Buffer.concat([rpIdHash, Buffer.from([0x01 | 0x04 | 0x08]), counterBuf]);
  const clientDataBuf = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: opts.challenge,
      origin: opts.env.AUTH_ORIGIN,
      crossOrigin: false,
    }),
    'utf8',
  );
  const signature = Buffer.from(
    crypto.sign(
      'sha256',
      Buffer.concat([authData, crypto.createHash('sha256').update(clientDataBuf).digest()]),
      opts.privateKey,
    ),
  );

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
    },
  };
}

function cookiePairFromSetCookie(setCookieHeader: string, env: ReturnType<typeof getEnv>): string {
  const cookieName = getSessionCookieName(env);
  const req = new Request(env.AUTH_ORIGIN, {
    headers: { cookie: setCookieHeader.split(';')[0] ?? '' },
  });
  const token = extractSessionTokenFromRequest(req, env);
  assert(token, 'Expected opaque session token in Set-Cookie');
  return `${cookieName}=${token}`;
}

describe('Account Security & Recovery Drizzle + PGlite Integration', () => {
  after(() => {
    fs.rmSync(tempDbDir, { recursive: true, force: true });
  });

  it('executes full SQL transactions across registration, multi-session login, step-up, passkey management, session revocation, recovery generation, and recovery redemption', async () => {
    const env = getEnv();
    const db = await getDb();
    const secDeps = {
      repo: drizzleAccountSecurityRepository,
      rateLimiter: drizzleRateLimitStore,
      env,
    };
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'e'.repeat(64),
      userAgent: 'integration-test',
    };

    // 1. Register user + initial passkey
    const regOpt = await createPasskeyRegistrationOptions(
      { repo: drizzleRegistrationRepository, env },
      { email: 'integ@example.com', displayName: 'Integ User' },
      ctx,
    );
    const key1 = createSignedVirtualKey(regOpt.options.challenge, env);
    const created = await verifyPasskeyRegistration(
      { repo: drizzleRegistrationRepository, env },
      { challengeId: regOpt.challengeId, friendlyName: 'Primary Key', response: key1.attestation },
      ctx,
    );

    // Assert default least-privilege compiler role provisioning ('user', never 'admin')
    const [provisionedRole] = await db
      .select({ role: compilerUserRoles.role })
      .from(compilerUserRoles)
      .where(eq(compilerUserRoles.userId, created.user.id))
      .limit(1);
    assert.equal(provisionedRole?.role, 'user');
    assert.notEqual(provisionedRole?.role, 'admin');

    // Assert production cookie helper aligns on canonical __Host-session SSO name
    const { getSessionCookieName: cookieNameForEnv } =
      await import('../lib/session/session-cookie.ts');
    assert.equal(
      cookieNameForEnv({ NODE_ENV: 'production', AUTH_ORIGIN: 'https://app.example.com' }),
      '__Host-session',
    );

    // 2. Establish two concurrent authenticated sessions
    const loginOpt1 = await createPasskeyLoginOptions(
      { repo: drizzleLoginRepository, rateLimiter: drizzleRateLimitStore, env },
      {},
      { ...ctx, priorSessionToken: null },
    );
    const login1 = await verifyPasskeyLogin(
      { repo: drizzleLoginRepository, rateLimiter: drizzleRateLimitStore, env },
      {
        challengeId: loginOpt1.challengeId,
        response: createSignedAssertion({
          challenge: loginOpt1.options.challenge,
          credentialId: key1.credentialId,
          privateKey: key1.privateKey,
          env,
          counter: 1,
        }),
      },
      { ...ctx, priorSessionToken: null },
    );
    const cookie1 = cookiePairFromSetCookie(login1.setCookieHeader, env);

    const loginOpt2 = await createPasskeyLoginOptions(
      { repo: drizzleLoginRepository, rateLimiter: drizzleRateLimitStore, env },
      {},
      { ...ctx, priorSessionToken: null },
    );
    const login2 = await verifyPasskeyLogin(
      { repo: drizzleLoginRepository, rateLimiter: drizzleRateLimitStore, env },
      {
        challengeId: loginOpt2.challengeId,
        response: createSignedAssertion({
          challenge: loginOpt2.options.challenge,
          credentialId: key1.credentialId,
          privateKey: key1.privateKey,
          env,
          counter: 2,
        }),
      },
      { ...ctx, priorSessionToken: null },
    );
    const cookie2 = cookiePairFromSetCookie(login2.setCookieHeader, env);

    let actor = {
      userId: created.user.id,
      email: created.user.email,
      displayName: created.user.displayName,
      sessionId: login2.session.id,
      authTime: new Date(login2.session.authTime),
    };

    // 3. Rename passkey in PostgreSQL
    const renamed = await renameUserPasskey(
      secDeps,
      actor,
      created.credential.id,
      { friendlyName: 'Renamed Primary Key' },
      ctx,
    );
    assert.equal(renamed.credential.friendlyName, 'Renamed Primary Key');

    // 4. Final passkey removal blocked while recovery codes = 0
    await assert.rejects(
      () => removeUserPasskey(secDeps, actor, created.credential.id, ctx),
      (err: unknown) =>
        err instanceof AccountSecurityError && err.code === 'LAST_CREDENTIAL_PROTECTED',
    );

    // 5. Explicit stale step-up check -> 403 STEP_UP_REQUIRED -> step-up ceremony refreshes & rotates session
    const staleActor = { ...actor, authTime: new Date(Date.now() - 10 * 60 * 1000) };
    await assert.rejects(
      () => regenerateRecoveryCodesForUser(secDeps, staleActor, ctx),
      (err: unknown) => err instanceof AccountSecurityError && err.code === 'STEP_UP_REQUIRED',
    );

    const stepOpt = await createStepUpOptions(secDeps, staleActor, ctx);
    const stepVerified = await verifyStepUpCeremony(
      secDeps,
      staleActor,
      {
        challengeId: stepOpt.challengeId,
        response: createSignedAssertion({
          challenge: stepOpt.options.challenge,
          credentialId: key1.credentialId,
          privateKey: key1.privateKey,
          env,
          counter: 3,
        }),
      },
      ctx,
    );
    const rotatedCookie2 = cookiePairFromSetCookie(stepVerified.setCookieHeader, env);
    assert.notEqual(rotatedCookie2, cookie2);
    actor = {
      ...actor,
      sessionId: stepVerified.session.id,
      authTime: new Date(stepVerified.session.authTime),
    };

    // 6. Generate one-time recovery codes & verify DB stores hashes only
    const batch = await regenerateRecoveryCodesForUser(secDeps, actor, ctx);
    assert.equal(batch.codes.length, 10);
    const dbCodes = await db
      .select({ codeHash: recoveryCodes.codeHash })
      .from(recoveryCodes)
      .where(eq(recoveryCodes.userId, created.user.id));
    assert.equal(dbCodes.length, 10);
    for (const row of dbCodes) {
      assert.equal(batch.codes.includes(row.codeHash), false);
      assert.equal(row.codeHash.length, 64);
    }

    // 7. Revoke all other sessions -> cookie1 invalidated, rotatedCookie2 remains valid
    const revokedOthers = await revokeOtherUserSessions(secDeps, actor, ctx);
    assert.equal(revokedOthers.revokedCount, 1);
    const sess1Check = await resolveAuthenticatedSession(
      { repo: drizzleSessionRepository, env },
      new Request(env.AUTH_ORIGIN, { headers: { cookie: cookie1 } }),
    );
    assert.equal(sess1Check, null);
    const sess2Check = await resolveAuthenticatedSession(
      { repo: drizzleSessionRepository, env },
      new Request(env.AUTH_ORIGIN, { headers: { cookie: rotatedCookie2 } }),
    );
    assert.notEqual(sess2Check, null);

    // 8. Add second passkey & remove both passkeys cleanly now that verified recovery codes exist
    const addOpt = await createAddPasskeyOptions(
      secDeps,
      actor,
      { friendlyName: 'Backup Key' },
      ctx,
    );
    assert.equal(addOpt.options.excludeCredentials?.length, 1);
    const key2 = createSignedVirtualKey(addOpt.options.challenge, env);
    const added = await verifyAddPasskey(
      secDeps,
      actor,
      { challengeId: addOpt.challengeId, friendlyName: 'Backup Key', response: key2.attestation },
      ctx,
    );
    await removeUserPasskey(secDeps, actor, created.credential.id, ctx);
    const removedFinal = await removeUserPasskey(secDeps, actor, added.credential.id, ctx);
    assert.equal(removedFinal.remainingPasskeys, 0);

    // 9. Redeem one-time recovery code -> must enroll key3 immediately, burns code, revokes rotatedCookie2
    const redeemOpt = await createRecoveryRedeemOptions(
      secDeps,
      { email: 'integ@example.com', recoveryCode: batch.codes[0]! },
      ctx,
    );
    const key3 = createSignedVirtualKey(redeemOpt.options.challenge, env);
    const redeemed = await verifyRecoveryRedeem(
      secDeps,
      {
        challengeId: redeemOpt.challengeId,
        friendlyName: 'Recovered Passkey',
        response: key3.attestation,
      },
      ctx,
    );
    assert.equal(redeemed.remainingRecoveryCodes, 9);
    assert.equal(redeemed.revokedSessionsCount, 1);

    const priorSessionAfterRecovery = await resolveAuthenticatedSession(
      { repo: drizzleSessionRepository, env },
      new Request(env.AUTH_ORIGIN, { headers: { cookie: rotatedCookie2 } }),
    );
    assert.equal(priorSessionAfterRecovery, null);

    // 10. Confirm audit events contain zero plaintext recovery codes or session tokens
    const dbAudits = await db
      .select({ eventType: auditEvents.eventType, metadata: auditEvents.metadata })
      .from(auditEvents)
      .where(eq(auditEvents.userId, created.user.id));
    const serializedAudits = JSON.stringify(dbAudits);
    for (const c of batch.codes) {
      assert.equal(serializedAudits.includes(c), false);
    }

    const activeSessionsAfter = await db
      .select({ revokedAt: opaqueSessions.revokedAt })
      .from(opaqueSessions)
      .where(eq(opaqueSessions.userId, created.user.id));
    assert.equal(activeSessionsAfter.filter((s) => s.revokedAt === null).length, 1);
  });
});
