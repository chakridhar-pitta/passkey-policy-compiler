import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import type {
  SafeAuditEventSummary,
  SafeCredentialSummary,
} from '../lib/account/account-queries.ts';
import {
  AccountSecurityError,
  createAddPasskeyOptions,
  createRecoveryRedeemOptions,
  createStepUpOptions,
  getRecoveryCodeStatusForUser,
  listUserAuditEvents,
  listUserPasskeys,
  regenerateRecoveryCodesForUser,
  removeUserPasskey,
  renameUserPasskey,
  revokeOtherUserSessions,
  verifyAddPasskey,
  verifyRecoveryRedeem,
  verifyStepUpCeremony,
} from '../lib/account/account-security-service.ts';
import {
  AccountCredentialConflictError,
  type AccountSecurityRepository,
  type ActiveRecoveryCodeRecord,
  type AuthenticatedActor,
  type CompleteRecoveryRedeemInput,
  type CompleteStepUpInput,
  type PersistAdditionalCredentialInput,
  type RecoveryCodeStatusView,
  type RedeemRecoveryRepoResult,
  type RemovePasskeyRepoResult,
  type StoredAddOrRecoveryChallenge,
  type UserWebAuthnProfile,
} from '../lib/account/account-security-types.ts';
import type { SafeAuditEventInput } from '../lib/audit/logger.ts';
import type {
  RateLimitPolicy,
  RateLimitResult,
  RateLimitStore,
} from '../lib/rate-limit/limiter.ts';
import {
  generateRecoveryCodeBatch,
  hashRecoveryCode,
  verifyRecoveryCodeHash,
} from '../lib/recovery/recovery-codes.ts';
import type {
  StoredCredentialWithUser,
  StoredLoginChallenge,
} from '../lib/webauthn/login-types.ts';

const TEST_ENV = {
  NODE_ENV: 'production' as const,
  AUTH_ORIGIN: 'https://auth.example.com',
  AUTH_RP_ID: 'auth.example.com',
  AUTH_RP_NAME: 'Keyguard Test',
  RECOVERY_PEPPER: 'unit-test-recovery-pepper-0123456789abcdef',
  AUDIT_HASH_KEY: 'unit-test-audit-key-fedcba9876543210fedcba98',
  SESSION_IDLE_TTL_SECONDS: 900,
  SESSION_ABSOLUTE_TTL_SECONDS: 28_800,
};

function encodeCborBytes(bytes: Buffer): Buffer {
  if (bytes.length < 24) {
    return Buffer.concat([Buffer.from([0x40 | bytes.length]), bytes]);
  }
  return Buffer.concat([Buffer.from([0x58, bytes.length]), bytes]);
}

function createVirtualKeyAndAttestation(opts: {
  challenge: string;
  origin?: string;
  rpId?: string;
  userVerified?: boolean;
  credentialIdBytes?: Buffer;
}): {
  privateKey: crypto.KeyObject;
  cosePublicKey: Buffer;
  response: RegistrationResponseJSON;
} {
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

  const rpIdHash = crypto
    .createHash('sha256')
    .update(opts.rpId ?? TEST_ENV.AUTH_RP_ID)
    .digest();

  const flagsByte = 0x01 | ((opts.userVerified ?? true) ? 0x04 : 0x00) | 0x08 | 0x10 | 0x40;
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(0, 0);
  const credentialIdBytes = opts.credentialIdBytes ?? crypto.randomBytes(32);
  const credIdLenBuf = Buffer.alloc(2);
  credIdLenBuf.writeUInt16BE(credentialIdBytes.length, 0);

  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([flagsByte]),
    signCountBuf,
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
      challenge: opts.challenge,
      origin: opts.origin ?? TEST_ENV.AUTH_ORIGIN,
      crossOrigin: false,
    }),
    'utf8',
  );

  const credIdB64 = credentialIdBytes.toString('base64url');
  return {
    privateKey,
    cosePublicKey,
    response: {
      id: credIdB64,
      rawId: credIdB64,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
        transports: ['internal', 'hybrid'],
      },
    },
  };
}

function createSignedAssertion(opts: {
  challenge: string;
  credentialId: string;
  userHandle?: string;
  privateKey: crypto.KeyObject;
  userVerified?: boolean;
  counter?: number;
}): AuthenticationResponseJSON {
  const rpIdHash = crypto.createHash('sha256').update(TEST_ENV.AUTH_RP_ID).digest();
  const flags = 0x01 | ((opts.userVerified ?? true) ? 0x04 : 0x00) | 0x08 | 0x10;
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(opts.counter ?? 1, 0);

  const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), counterBuf]);
  const clientDataBuf = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: opts.challenge,
      origin: TEST_ENV.AUTH_ORIGIN,
      crossOrigin: false,
    }),
    'utf8',
  );
  const clientDataHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signature = Buffer.from(
    crypto.sign('sha256', Buffer.concat([authData, clientDataHash]), opts.privateKey),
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
      ...(opts.userHandle ? { userHandle: opts.userHandle } : {}),
    },
  };
}

class MemoryRateLimiter implements RateLimitStore {
  private counts = new Map<string, number>();

  async consume(
    bucketKey: string,
    _actorHash: string,
    policy: RateLimitPolicy,
    now: Date,
  ): Promise<RateLimitResult> {
    const count = (this.counts.get(bucketKey) ?? 0) + 1;
    this.counts.set(bucketKey, count);
    const allowed = count <= policy.maxAttempts;
    return {
      allowed,
      limit: policy.maxAttempts,
      remaining: allowed ? policy.maxAttempts - count : 0,
      resetAtEpochSeconds: Math.ceil(now.getTime() / 1000) + policy.windowSeconds,
      retryAfterSeconds: allowed ? 0 : policy.blockSeconds,
    };
  }
}

class InMemoryAccountSecurityRepo implements AccountSecurityRepository {
  public user = {
    id: crypto.randomUUID(),
    handle: 'alice@example.com',
    displayName: 'Alice',
    webauthnUserId: crypto.randomBytes(32).toString('base64url'),
    status: 'active',
  };

  public credentials = new Map<
    string,
    {
      rowId: string;
      userId: string;
      credentialId: string;
      publicKey: Buffer;
      signCount: number;
      transports: ('internal' | 'hybrid' | 'usb')[];
      deviceType: 'multiDevice' | 'singleDevice';
      backupEligible: boolean;
      backedUp: boolean;
      friendlyName: string;
      createdAt: Date;
      lastUsedAt: Date | null;
      revokedAt: Date | null;
    }
  >();

  public sessions = new Map<
    string,
    { id: string; userId: string; tokenHash: string; revokedAt: Date | null }
  >();
  public recoveryCodes = new Map<
    string,
    {
      id: string;
      userId: string;
      codeHash: string;
      batchVersion: number;
      usedAt: Date | null;
      revokedAt: Date | null;
      createdAt: Date;
    }
  >();
  public challenges = new Map<string, StoredAddOrRecoveryChallenge & { userId: string | null }>();
  public audits: (SafeAuditEventInput & { id: string; createdAt: Date })[] = [];

  seedCredential(opts: { publicKey: Buffer; credentialId: string; friendlyName: string }): string {
    const rowId = crypto.randomUUID();
    this.credentials.set(rowId, {
      rowId,
      userId: this.user.id,
      credentialId: opts.credentialId,
      publicKey: opts.publicKey,
      signCount: 0,
      transports: ['internal', 'hybrid'],
      deviceType: 'multiDevice',
      backupEligible: true,
      backedUp: true,
      friendlyName: opts.friendlyName,
      createdAt: new Date(),
      lastUsedAt: null,
      revokedAt: null,
    });
    return rowId;
  }

  seedSession(id: string): void {
    this.sessions.set(id, {
      id,
      userId: this.user.id,
      tokenHash: crypto.randomBytes(32).toString('hex'),
      revokedAt: null,
    });
  }

  async findUserWebAuthnProfileById(userId: string): Promise<UserWebAuthnProfile | null> {
    if (userId !== this.user.id) return null;
    const active = [...this.credentials.values()]
      .filter((c) => c.userId === userId && c.revokedAt === null)
      .map((c) => ({ credentialId: c.credentialId, transports: c.transports }));
    return { ...this.user, credentials: active };
  }

  async findUserWebAuthnProfileByHandle(handle: string): Promise<UserWebAuthnProfile | null> {
    if (handle !== this.user.handle) return null;
    return this.findUserWebAuthnProfileById(this.user.id);
  }

  async listSafeCredentialsByUserId(userId: string): Promise<SafeCredentialSummary[]> {
    return [...this.credentials.values()]
      .filter((c) => c.userId === userId && c.revokedAt === null)
      .map((c) => ({
        id: c.rowId,
        friendlyName: c.friendlyName,
        deviceType: c.deviceType,
        backupEligible: c.backupEligible,
        backedUp: c.backedUp,
        transports: c.transports,
        lastUsedAt: c.lastUsedAt ? c.lastUsedAt.toISOString() : null,
        createdAt: c.createdAt.toISOString(),
      }));
  }

  async listSafeAuditEventsByUserId(userId: string, limit = 25): Promise<SafeAuditEventSummary[]> {
    return this.audits
      .filter((a) => a.userId === userId)
      .slice(-limit)
      .reverse()
      .map((a) => ({
        id: a.id,
        eventType: a.eventType,
        outcome: a.outcome,
        createdAt: a.createdAt.toISOString(),
      }));
  }

  async renameCredentialForUser(input: {
    userId: string;
    credentialRowId: string;
    friendlyName: string;
    sessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<SafeCredentialSummary | null> {
    const cred = this.credentials.get(input.credentialRowId);
    if (!cred || cred.userId !== input.userId || cred.revokedAt !== null) return null;
    cred.friendlyName = input.friendlyName;
    await this.recordAuditEvent({
      userId: input.userId,
      credentialId: cred.rowId,
      sessionId: input.sessionId,
      eventType: 'PASSKEY_RENAMED',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
    });
    return {
      id: cred.rowId,
      friendlyName: cred.friendlyName,
      deviceType: cred.deviceType,
      backupEligible: cred.backupEligible,
      backedUp: cred.backedUp,
      transports: cred.transports,
      lastUsedAt: cred.lastUsedAt ? cred.lastUsedAt.toISOString() : null,
      createdAt: cred.createdAt.toISOString(),
    };
  }

  async createUserBoundChallenge(input: {
    challenge: string;
    ceremonyType: 'step_up' | 'add_credential' | 'recovery_enroll';
    userId: string;
    webauthnUserId?: string;
    recoveryCodeId?: string;
    expiresAt: Date;
  }): Promise<{ id: string }> {
    const id = crypto.randomUUID();
    this.challenges.set(id, {
      id,
      challenge: input.challenge,
      ceremonyType: input.ceremonyType,
      userId: input.userId,
      recoveryCodeId: input.recoveryCodeId ?? null,
      webauthnUserId: input.webauthnUserId ?? null,
      expiresAt: input.expiresAt,
      consumedAt: null,
    });
    return { id };
  }

  async consumeStepUpChallenge(
    challengeId: string,
    userId: string,
    now: Date,
  ): Promise<StoredLoginChallenge | null> {
    const ch = this.challenges.get(challengeId);
    if (
      !ch ||
      ch.ceremonyType !== 'step_up' ||
      ch.userId !== userId ||
      ch.consumedAt !== null ||
      ch.expiresAt.getTime() <= now.getTime()
    ) {
      return null;
    }
    ch.consumedAt = now;
    return ch;
  }

  async consumeAddCredentialChallenge(
    challengeId: string,
    userId: string,
    now: Date,
  ): Promise<StoredAddOrRecoveryChallenge | null> {
    const ch = this.challenges.get(challengeId);
    if (
      !ch ||
      ch.ceremonyType !== 'add_credential' ||
      ch.userId !== userId ||
      ch.consumedAt !== null ||
      ch.expiresAt.getTime() <= now.getTime()
    ) {
      return null;
    }
    ch.consumedAt = now;
    return ch;
  }

  async consumeRecoveryEnrollChallenge(
    challengeId: string,
    now: Date,
  ): Promise<StoredAddOrRecoveryChallenge | null> {
    const ch = this.challenges.get(challengeId);
    if (
      !ch ||
      ch.ceremonyType !== 'recovery_enroll' ||
      ch.consumedAt !== null ||
      ch.expiresAt.getTime() <= now.getTime()
    ) {
      return null;
    }
    ch.consumedAt = now;
    return ch;
  }

  async findActiveCredentialForUserById(
    credentialId: string,
    userId: string,
  ): Promise<StoredCredentialWithUser | null> {
    const cred = [...this.credentials.values()].find(
      (c) => c.credentialId === credentialId && c.userId === userId && c.revokedAt === null,
    );
    if (!cred) return null;
    return {
      credentialRecordId: cred.rowId,
      credentialId: cred.credentialId,
      publicKey: cred.publicKey,
      signCount: cred.signCount,
      transports: cred.transports,
      deviceType: cred.deviceType,
      backedUp: cred.backedUp,
      user: this.user,
    };
  }

  async completeStepUpLogin(input: CompleteStepUpInput): Promise<{ sessionId: string }> {
    const cred = this.credentials.get(input.credentialRecordId);
    if (cred) {
      cred.signCount = input.nextSignCount;
      cred.lastUsedAt = input.authTime;
    }
    const prior = this.sessions.get(input.priorSessionId);
    if (prior) prior.revokedAt = input.authTime;
    const newId = crypto.randomUUID();
    this.sessions.set(newId, {
      id: newId,
      userId: input.userId,
      tokenHash: input.newTokenHash,
      revokedAt: null,
    });
    await this.recordAuditEvent({
      userId: input.userId,
      credentialId: input.credentialRecordId,
      sessionId: newId,
      eventType: 'STEP_UP_SUCCESS',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
    });
    return { sessionId: newId };
  }

  async persistAdditionalCredential(
    input: PersistAdditionalCredentialInput,
  ): Promise<SafeCredentialSummary> {
    const duplicate = [...this.credentials.values()].some(
      (c) => c.credentialId === input.credentialId,
    );
    if (duplicate) {
      throw new AccountCredentialConflictError();
    }
    const rowId = crypto.randomUUID();
    const now = new Date();
    this.credentials.set(rowId, {
      rowId,
      userId: input.userId,
      credentialId: input.credentialId,
      publicKey: input.publicKey,
      signCount: input.signCount,
      transports: input.transports as ('internal' | 'hybrid' | 'usb')[],
      deviceType: input.deviceType,
      backupEligible: input.backupEligible,
      backedUp: input.backedUp,
      friendlyName: input.friendlyName,
      createdAt: now,
      lastUsedAt: null,
      revokedAt: null,
    });
    await this.recordAuditEvent({
      userId: input.userId,
      credentialId: rowId,
      sessionId: input.sessionId,
      eventType: 'PASSKEY_ADDED',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
    });
    return {
      id: rowId,
      friendlyName: input.friendlyName,
      deviceType: input.deviceType,
      backupEligible: input.backupEligible,
      backedUp: input.backedUp,
      transports: input.transports,
      lastUsedAt: null,
      createdAt: now.toISOString(),
    };
  }

  async removeCredentialForUser(input: {
    userId: string;
    credentialRowId: string;
    sessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<RemovePasskeyRepoResult> {
    const activeCreds = [...this.credentials.values()].filter(
      (c) => c.userId === input.userId && c.revokedAt === null,
    );
    const target = activeCreds.find((c) => c.rowId === input.credentialRowId);
    if (!target) return { status: 'not_found' };

    const activeRecovery = [...this.recoveryCodes.values()].filter(
      (r) => r.userId === input.userId && r.usedAt === null && r.revokedAt === null,
    );

    if (activeCreds.length <= 1 && activeRecovery.length === 0) {
      await this.recordAuditEvent({
        userId: input.userId,
        credentialId: input.credentialRowId,
        sessionId: input.sessionId,
        eventType: 'PASSKEY_REMOVE_BLOCKED',
        outcome: 'blocked',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
      });
      return { status: 'last_credential_protected' };
    }

    target.revokedAt = input.now;
    await this.recordAuditEvent({
      userId: input.userId,
      credentialId: target.rowId,
      sessionId: input.sessionId,
      eventType: 'PASSKEY_REMOVED',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
    });
    return { status: 'removed', remainingPasskeys: activeCreds.length - 1 };
  }

  async revokeOtherSessionsForUser(input: {
    userId: string;
    currentSessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<{ revokedCount: number }> {
    let revokedCount = 0;
    for (const sess of this.sessions.values()) {
      if (
        sess.userId === input.userId &&
        sess.id !== input.currentSessionId &&
        sess.revokedAt === null
      ) {
        sess.revokedAt = input.now;
        revokedCount += 1;
      }
    }
    await this.recordAuditEvent({
      userId: input.userId,
      sessionId: input.currentSessionId,
      eventType: 'SESSIONS_REVOKED_OTHERS',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
      metadata: { revokedCount },
    });
    return { revokedCount };
  }

  async getRecoveryCodeStatus(userId: string): Promise<RecoveryCodeStatusView> {
    const active = [...this.recoveryCodes.values()].filter(
      (r) => r.userId === userId && r.usedAt === null && r.revokedAt === null,
    );
    const all = [...this.recoveryCodes.values()].filter((r) => r.userId === userId);
    const latest = all[all.length - 1];
    return {
      remainingCount: active.length,
      batchVersion: latest?.batchVersion ?? 0,
      lastGeneratedAt: latest ? latest.createdAt.toISOString() : null,
    };
  }

  async replaceRecoveryCodesForUser(input: {
    userId: string;
    sessionId: string;
    codeHashes: string[];
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<{ batchVersion: number; remainingCount: number; generatedAt: Date }> {
    let maxBatch = 0;
    for (const row of this.recoveryCodes.values()) {
      if (row.userId === input.userId) {
        maxBatch = Math.max(maxBatch, row.batchVersion);
        if (row.usedAt === null && row.revokedAt === null) {
          row.revokedAt = input.now;
        }
      }
    }
    const batchVersion = maxBatch + 1;
    for (const codeHash of input.codeHashes) {
      const id = crypto.randomUUID();
      this.recoveryCodes.set(id, {
        id,
        userId: input.userId,
        codeHash,
        batchVersion,
        usedAt: null,
        revokedAt: null,
        createdAt: input.now,
      });
    }
    await this.recordAuditEvent({
      userId: input.userId,
      sessionId: input.sessionId,
      eventType: 'RECOVERY_CODES_GENERATED',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
      metadata: { batchVersion, issuedCount: input.codeHashes.length },
    });
    return { batchVersion, remainingCount: input.codeHashes.length, generatedAt: input.now };
  }

  async findActiveRecoveryCodesByUserId(userId: string): Promise<ActiveRecoveryCodeRecord[]> {
    return [...this.recoveryCodes.values()]
      .filter((r) => r.userId === userId && r.usedAt === null && r.revokedAt === null)
      .map((r) => ({ id: r.id, codeHash: r.codeHash }));
  }

  async completeRecoveryRedeem(
    input: CompleteRecoveryRedeemInput,
  ): Promise<RedeemRecoveryRepoResult> {
    const codeRow = this.recoveryCodes.get(input.recoveryCodeId);
    if (
      !codeRow ||
      codeRow.userId !== input.userId ||
      codeRow.usedAt !== null ||
      codeRow.revokedAt !== null
    ) {
      return { status: 'code_unavailable' };
    }
    if ([...this.credentials.values()].some((c) => c.credentialId === input.credentialId)) {
      throw new AccountCredentialConflictError();
    }
    codeRow.usedAt = input.authTime;

    const credRowId = crypto.randomUUID();
    this.credentials.set(credRowId, {
      rowId: credRowId,
      userId: input.userId,
      credentialId: input.credentialId,
      publicKey: input.publicKey,
      signCount: input.signCount,
      transports: input.transports as ('internal' | 'hybrid' | 'usb')[],
      deviceType: input.deviceType,
      backupEligible: input.backupEligible,
      backedUp: input.backedUp,
      friendlyName: input.friendlyName,
      createdAt: input.authTime,
      lastUsedAt: null,
      revokedAt: null,
    });

    let revokedSessionsCount = 0;
    for (const s of this.sessions.values()) {
      if (s.userId === input.userId && s.revokedAt === null) {
        s.revokedAt = input.authTime;
        revokedSessionsCount += 1;
      }
    }

    const sessionId = crypto.randomUUID();
    this.sessions.set(sessionId, {
      id: sessionId,
      userId: input.userId,
      tokenHash: input.newTokenHash,
      revokedAt: null,
    });

    const remainingRecoveryCodes = (await this.findActiveRecoveryCodesByUserId(input.userId))
      .length;
    await this.recordAuditEvent({
      userId: input.userId,
      credentialId: credRowId,
      sessionId,
      eventType: 'RECOVERY_REDEEMED',
      outcome: 'success',
      requestId: input.requestId,
      ipHmac: input.ipHmac,
      metadata: { revokedSessionsCount, remainingRecoveryCodes },
    });

    return {
      status: 'redeemed',
      sessionId,
      credential: {
        id: credRowId,
        friendlyName: input.friendlyName,
        deviceType: input.deviceType,
        backupEligible: input.backupEligible,
        backedUp: input.backedUp,
        transports: input.transports,
        lastUsedAt: null,
        createdAt: input.authTime.toISOString(),
      },
      remainingRecoveryCodes,
      revokedSessionsCount,
    };
  }

  async recordAuditEvent(event: SafeAuditEventInput): Promise<void> {
    this.audits.push({ ...event, id: crypto.randomUUID(), createdAt: new Date() });
  }
}

describe('Account Security & Recovery Unit Suite', () => {
  it('generates 10 CSPRNG recovery codes, normalizes formatting, and verifies via keyed HMAC only', () => {
    const batch = generateRecoveryCodeBatch();
    assert.equal(batch.length, 10);
    assert.equal(new Set(batch).size, 10);
    for (const code of batch) {
      assert.match(code, /^[A-Z2-9]{5}-[A-Z2-9]{5}-[A-Z2-9]{5}-[A-Z2-9]{5}$/);
      const hash = hashRecoveryCode(code, TEST_ENV.RECOVERY_PEPPER);
      assert.equal(hash.length, 64);
      assert.notEqual(hash, code);
      // Lowercase and stripped separators normalize cleanly
      assert.equal(
        verifyRecoveryCodeHash(
          code.toLowerCase().replace(/-/g, ' '),
          hash,
          TEST_ENV.RECOVERY_PEPPER,
        ),
        true,
      );
      assert.equal(
        verifyRecoveryCodeHash('AAAAA-AAAAA-AAAAA-AAAAA', hash, TEST_ENV.RECOVERY_PEPPER),
        false,
      );
    }
  });

  it('requires fresh passkey verification (UV=true) for sensitive actions and rotates session on step-up', async () => {
    const repo = new InMemoryAccountSecurityRepo();
    const rateLimiter = new MemoryRateLimiter();
    const deps = { repo, rateLimiter, env: TEST_ENV };
    const credIdBytes = crypto.randomBytes(32);
    const credId = credIdBytes.toString('base64url');
    const fixture = createVirtualKeyAndAttestation({
      challenge: 'init',
      credentialIdBytes: credIdBytes,
    });
    repo.seedCredential({
      publicKey: fixture.cosePublicKey,
      credentialId: credId,
      friendlyName: 'Primary Key',
    });

    const now = new Date();
    const staleActor: AuthenticatedActor = {
      userId: repo.user.id,
      email: repo.user.handle,
      displayName: repo.user.displayName,
      sessionId: crypto.randomUUID(),
      authTime: new Date(now.getTime() - 10 * 60 * 1000),
    };
    repo.seedSession(staleActor.sessionId);

    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'b'.repeat(64),
      userAgent: 'node-test',
      now,
    };

    await assert.rejects(
      () => regenerateRecoveryCodesForUser(deps, staleActor, ctx),
      (err: unknown) =>
        err instanceof AccountSecurityError &&
        err.status === 403 &&
        err.code === 'STEP_UP_REQUIRED',
    );
    await assert.rejects(
      () => createAddPasskeyOptions(deps, staleActor, {}, ctx),
      (err: unknown) =>
        err instanceof AccountSecurityError &&
        err.status === 403 &&
        err.code === 'STEP_UP_REQUIRED',
    );
    await assert.rejects(
      () => revokeOtherUserSessions(deps, staleActor, ctx),
      (err: unknown) =>
        err instanceof AccountSecurityError &&
        err.status === 403 &&
        err.code === 'STEP_UP_REQUIRED',
    );

    const stepUpOpt = await createStepUpOptions(deps, staleActor, ctx);
    assert.equal(stepUpOpt.options.userVerification, 'required');

    // Missing UV fails step-up verification
    const noUvAssertion = createSignedAssertion({
      challenge: stepUpOpt.options.challenge,
      credentialId: credId,
      userHandle: repo.user.webauthnUserId,
      privateKey: fixture.privateKey,
      userVerified: false,
    });
    await assert.rejects(
      () =>
        verifyStepUpCeremony(
          deps,
          staleActor,
          { challengeId: stepUpOpt.challengeId, response: noUvAssertion },
          ctx,
        ),
      (err: unknown) => err instanceof AccountSecurityError && err.status === 401,
    );

    // Valid UV succeeds and rotates session
    const stepUpOpt2 = await createStepUpOptions(deps, staleActor, ctx);
    const validAssertion = createSignedAssertion({
      challenge: stepUpOpt2.options.challenge,
      credentialId: credId,
      userHandle: repo.user.webauthnUserId,
      privateKey: fixture.privateKey,
      userVerified: true,
    });
    const verified = await verifyStepUpCeremony(
      deps,
      staleActor,
      { challengeId: stepUpOpt2.challengeId, response: validAssertion },
      ctx,
    );
    assert.equal(verified.verified, true);
    assert.notEqual(verified.session.id, staleActor.sessionId);
    assert.equal(repo.sessions.get(staleActor.sessionId)?.revokedAt !== null, true);
  });

  it('lists safe metadata only, renames passkey, adds backup passkey, revokes other sessions, and enforces final-passkey recovery rule', async () => {
    const repo = new InMemoryAccountSecurityRepo();
    const rateLimiter = new MemoryRateLimiter();
    const deps = { repo, rateLimiter, env: TEST_ENV };

    const cred1Bytes = crypto.randomBytes(32);
    const cred1Id = cred1Bytes.toString('base64url');
    const key1 = createVirtualKeyAndAttestation({
      challenge: 'init1',
      credentialIdBytes: cred1Bytes,
    });
    const row1 = repo.seedCredential({
      publicKey: key1.cosePublicKey,
      credentialId: cred1Id,
      friendlyName: 'Laptop Passkey',
    });

    const now = new Date();
    const currentSessionId = crypto.randomUUID();
    const otherSessionId = crypto.randomUUID();
    repo.seedSession(currentSessionId);
    repo.seedSession(otherSessionId);

    const actor: AuthenticatedActor = {
      userId: repo.user.id,
      email: repo.user.handle,
      displayName: repo.user.displayName,
      sessionId: currentSessionId,
      authTime: now,
    };
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'c'.repeat(64),
      userAgent: 'node-test',
      now,
    };

    const listed = await listUserPasskeys(deps, actor);
    assert.equal(listed.credentials.length, 1);
    assert.equal('credentialId' in listed.credentials[0]!, false);
    assert.equal('publicKey' in listed.credentials[0]!, false);
    assert.equal(listed.credentials[0]!.backedUp, true);

    const renamed = await renameUserPasskey(
      deps,
      actor,
      row1,
      { friendlyName: 'Work MacBook Touch ID' },
      ctx,
    );
    assert.equal(renamed.credential.friendlyName, 'Work MacBook Touch ID');

    // Final passkey cannot be deleted without recovery codes
    await assert.rejects(
      () => removeUserPasskey(deps, actor, row1, ctx),
      (err: unknown) =>
        err instanceof AccountSecurityError &&
        err.status === 409 &&
        err.code === 'LAST_CREDENTIAL_PROTECTED',
    );

    // Add second passkey
    const addOpt = await createAddPasskeyOptions(
      deps,
      actor,
      { friendlyName: 'USB Security Key' },
      ctx,
    );
    assert.equal(addOpt.options.excludeCredentials?.length, 1);
    const key2 = createVirtualKeyAndAttestation({ challenge: addOpt.options.challenge });
    const added = await verifyAddPasskey(
      deps,
      actor,
      {
        challengeId: addOpt.challengeId,
        friendlyName: 'USB Security Key',
        response: key2.response,
      },
      ctx,
    );
    assert.equal(added.credential.friendlyName, 'USB Security Key');

    // Remove first passkey succeeds because a second passkey exists
    const rm1 = await removeUserPasskey(deps, actor, row1, ctx);
    assert.equal(rm1.remainingPasskeys, 1);

    // Still cannot delete final passkey before recovery codes exist
    await assert.rejects(
      () => removeUserPasskey(deps, actor, added.credential.id, ctx),
      (err: unknown) =>
        err instanceof AccountSecurityError && err.code === 'LAST_CREDENTIAL_PROTECTED',
    );

    // Generate recovery codes -> final passkey deletion is now permitted!
    const codes = await regenerateRecoveryCodesForUser(deps, actor, ctx);
    assert.equal(codes.codes.length, 10);
    const status = await getRecoveryCodeStatusForUser(deps, actor, now);
    assert.equal(status.remainingCount, 10);

    const rmFinal = await removeUserPasskey(deps, actor, added.credential.id, ctx);
    assert.equal(rmFinal.remainingPasskeys, 0);

    // Revoke all other sessions keeps current session alive and revokes otherSessionId
    const revoked = await revokeOtherUserSessions(deps, actor, ctx);
    assert.equal(revoked.revokedCount, 1);
    assert.equal(repo.sessions.get(currentSessionId)?.revokedAt, null);
    assert.notEqual(repo.sessions.get(otherSessionId)?.revokedAt, null);

    const events = await listUserAuditEvents(deps, actor);
    assert(events.events.some((e) => e.eventType === 'RECOVERY_CODES_GENERATED'));
    assert(events.events.some((e) => e.eventType === 'SESSIONS_REVOKED_OTHERS'));
  });

  it('enforces single-use recovery code redemption, immediate passkey enrollment, session revocation, and rate limits', async () => {
    const repo = new InMemoryAccountSecurityRepo();
    const rateLimiter = new MemoryRateLimiter();
    const deps = { repo, rateLimiter, env: TEST_ENV };
    const now = new Date();
    const existingSessionId = crypto.randomUUID();
    repo.seedSession(existingSessionId);

    const actor: AuthenticatedActor = {
      userId: repo.user.id,
      email: repo.user.handle,
      displayName: repo.user.displayName,
      sessionId: existingSessionId,
      authTime: now,
    };
    const ctx = {
      requestId: crypto.randomUUID(),
      ipHmac: 'd'.repeat(64),
      userAgent: 'node-test',
      now,
    };
    const batch = await regenerateRecoveryCodesForUser(deps, actor, ctx);
    const recoveryCode = batch.codes[0]!;

    // Wrong code fails with uniform 401
    await assert.rejects(
      () =>
        createRecoveryRedeemOptions(
          deps,
          { email: repo.user.handle, recoveryCode: 'ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ' },
          ctx,
        ),
      (err: unknown) =>
        err instanceof AccountSecurityError &&
        err.status === 401 &&
        err.code === 'RECOVERY_INVALID',
    );

    // Valid code issues recovery_enroll challenge (does not bypass passkey creation)
    const redeemOpt = await createRecoveryRedeemOptions(
      deps,
      { email: repo.user.handle, recoveryCode },
      ctx,
    );

    const key3 = createVirtualKeyAndAttestation({ challenge: redeemOpt.options.challenge });
    const redeemed = await verifyRecoveryRedeem(
      deps,
      {
        challengeId: redeemOpt.challengeId,
        friendlyName: 'New Phone Key',
        response: key3.response,
      },
      ctx,
    );
    assert.equal(redeemed.credential.friendlyName, 'New Phone Key');
    assert.equal(redeemed.remainingRecoveryCodes, 9);
    assert.equal(redeemed.revokedSessionsCount, 1);
    assert.notEqual(repo.sessions.get(existingSessionId)?.revokedAt, null);

    // Reusing the same recovery code fails cleanly
    await assert.rejects(
      () => createRecoveryRedeemOptions(deps, { email: repo.user.handle, recoveryCode }, ctx),
      (err: unknown) => err instanceof AccountSecurityError && err.status === 401,
    );

    // IP rate limit trips cleanly after 5 total attempts
    for (let i = 0; i < 3; i += 1) {
      await assert.rejects(() =>
        createRecoveryRedeemOptions(
          deps,
          { email: repo.user.handle, recoveryCode: 'ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ' },
          ctx,
        ),
      );
    }
    await assert.rejects(
      () =>
        createRecoveryRedeemOptions(
          deps,
          { email: repo.user.handle, recoveryCode: batch.codes[1]! },
          ctx,
        ),
      (err: unknown) =>
        err instanceof AccountSecurityError && err.status === 429 && err.code === 'RATE_LIMITED',
    );
  });
});
