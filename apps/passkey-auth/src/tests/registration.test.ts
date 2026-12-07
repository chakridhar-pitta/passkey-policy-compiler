import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import type { RegistrationResponseJSON } from '@simplewebauthn/server';
import { COSEALG } from '@simplewebauthn/server/helpers';
import type { SafeAuditEventInput } from '../lib/audit/logger.ts';
import { assertValidOrigin, OriginForbiddenError } from '../lib/security/origin.ts';
import {
  createPasskeyRegistrationOptions,
  RegistrationServiceError,
  verifyPasskeyRegistration,
} from '../lib/webauthn/registration-service.ts';
import {
  type CreateSignupChallengeInput,
  type PersistedRegistrationResult,
  type PersistRegistrationInput,
  RegistrationConflictError,
  type RegistrationRepository,
  type StoredSignupChallenge,
} from '../lib/webauthn/registration-types.ts';

const TEST_ENV = {
  NODE_ENV: 'production' as const,
  AUTH_ORIGIN: 'https://auth.example.com',
  AUTH_RP_ID: 'auth.example.com',
  AUTH_RP_NAME: 'Passkey Auth Test',
  DATABASE_URL: 'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth',
  RECOVERY_PEPPER: 'test-only-0123456789abcdef0123456789abcdef',
  AUDIT_HASH_KEY: 'test-only-fedcba9876543210fedcba9876543210',
  TRUSTED_PROXY_COUNT: 0,
  SESSION_IDLE_TTL_SECONDS: 900,
  SESSION_ABSOLUTE_TTL_SECONDS: 28_800,
};

const TEST_CTX = {
  requestId: '00000000-0000-4000-8000-000000000001',
  ipHmac: 'a'.repeat(64),
};

function encodeCborBytes(bytes: Buffer): Buffer {
  if (bytes.length < 24) {
    return Buffer.concat([Buffer.from([0x40 | bytes.length]), bytes]);
  }
  if (bytes.length < 256) {
    return Buffer.concat([Buffer.from([0x58, bytes.length]), bytes]);
  }
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(bytes.length, 0);
  return Buffer.concat([Buffer.from([0x59]), lenBuf, bytes]);
}

function createVirtualAttestationResponse(opts: {
  challenge: string;
  origin?: string;
  rpId?: string;
  userPresent?: boolean;
  userVerified?: boolean;
  backupEligible?: boolean;
  backedUp?: boolean;
  credentialIdBytes?: Buffer;
}): RegistrationResponseJSON {
  const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  assert(typeof jwk.x === 'string' && typeof jwk.y === 'string');

  const xBytes = Buffer.from(jwk.x, 'base64url');
  const yBytes = Buffer.from(jwk.y, 'base64url');
  assert.equal(xBytes.length, 32);
  assert.equal(yBytes.length, 32);

  // COSE EC2 ES256 key: { 1: 2, 3: -7, -1: 1, -2: x, -3: y }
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

  const flagsByte =
    ((opts.userPresent ?? true) ? 0x01 : 0x00) |
    ((opts.userVerified ?? true) ? 0x04 : 0x00) |
    ((opts.backupEligible ?? true) ? 0x08 : 0x00) |
    ((opts.backedUp ?? false) ? 0x10 : 0x00) |
    0x40; // AT (attested credential data present)

  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(0, 0);

  const aaguid = Buffer.alloc(16, 0);
  const credentialIdBytes = opts.credentialIdBytes ?? crypto.randomBytes(32);
  const credIdLenBuf = Buffer.alloc(2);
  credIdLenBuf.writeUInt16BE(credentialIdBytes.length, 0);

  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([flagsByte]),
    signCountBuf,
    aaguid,
    credIdLenBuf,
    credentialIdBytes,
    cosePublicKey,
  ]);

  // CBOR map { "fmt": "none", "attStmt": {}, "authData": authData }
  const attestationObject = Buffer.concat([
    Buffer.from([0xa3]),
    Buffer.from([0x63]),
    Buffer.from('fmt', 'utf8'),
    Buffer.from([0x64]),
    Buffer.from('none', 'utf8'),
    Buffer.from([0x67]),
    Buffer.from('attStmt', 'utf8'),
    Buffer.from([0xa0]),
    Buffer.from([0x68]),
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

  const credentialId = credentialIdBytes.toString('base64url');
  return {
    id: credentialId,
    rawId: credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    response: {
      clientDataJSON: clientDataJSON.toString('base64url'),
      attestationObject: attestationObject.toString('base64url'),
      transports: ['internal', 'hybrid'],
    },
  };
}

class InMemoryRegistrationStore implements RegistrationRepository {
  public users = new Map<
    string,
    { id: string; handle: string; webauthnUserId: string; displayName: string }
  >();
  public credentials = new Map<string, PersistRegistrationInput & { id: string; userId: string }>();
  public challenges = new Map<string, StoredSignupChallenge>();
  public audits: SafeAuditEventInput[] = [];
  public failOnCredentialInsert = false;

  async findExistingAccountByHandle(handle: string) {
    for (const user of this.users.values()) {
      if (user.handle === handle) {
        const creds = [...this.credentials.values()]
          .filter((c) => c.userId === user.id)
          .map((c) => ({
            credentialId: c.credentialId,
            transports: c.transports as ('internal' | 'hybrid')[],
          }));
        return { webauthnUserId: user.webauthnUserId, credentials: creds };
      }
    }
    return null;
  }

  async createSignupChallenge(input: CreateSignupChallengeInput): Promise<{ id: string }> {
    const id = crypto.randomUUID();
    this.challenges.set(id, {
      id,
      challenge: input.challenge,
      ceremonyType: 'signup',
      pendingHandle: input.pendingHandle,
      pendingDisplayName: input.pendingDisplayName,
      webauthnUserId: input.webauthnUserId,
      expiresAt: input.expiresAt,
      consumedAt: null,
    });
    return { id };
  }

  async consumeSignupChallenge(challengeId: string): Promise<StoredSignupChallenge | null> {
    const row = this.challenges.get(challengeId);
    if (!row || row.ceremonyType !== 'signup' || row.consumedAt !== null) {
      return null;
    }
    if (row.expiresAt.getTime() <= Date.now()) {
      return null;
    }
    row.consumedAt = new Date();
    return row;
  }

  async persistVerifiedRegistration(
    input: PersistRegistrationInput,
  ): Promise<PersistedRegistrationResult> {
    // Snapshot for atomic rollback simulation matching PostgreSQL transaction semantics.
    const usersSnapshot = new Map(this.users);
    const credsSnapshot = new Map(this.credentials);
    const auditsSnapshot = [...this.audits];

    try {
      for (const existing of this.users.values()) {
        if (existing.handle === input.handle) {
          throw new RegistrationConflictError();
        }
      }
      if (this.credentials.has(input.credentialId)) {
        throw new RegistrationConflictError();
      }

      const userId = crypto.randomUUID();
      this.users.set(userId, {
        id: userId,
        handle: input.handle,
        webauthnUserId: input.webauthnUserId,
        displayName: input.displayName,
      });

      if (this.failOnCredentialInsert) {
        throw new Error('Simulated PostgreSQL constraint/IO failure after user insert');
      }

      const credRecordId = crypto.randomUUID();
      this.credentials.set(input.credentialId, {
        ...input,
        id: credRecordId,
        userId,
      });

      this.audits.push({
        userId,
        eventType: 'ACCOUNT_CREATED',
        outcome: 'success',
        credentialId: credRecordId,
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: { deviceType: input.deviceType, backedUp: input.backedUp },
      });

      return {
        user: { id: userId, email: input.handle, displayName: input.displayName },
        credential: {
          id: credRecordId,
          credentialId: input.credentialId,
          friendlyName: input.friendlyName,
          deviceType: input.deviceType,
          backupEligible: input.backupEligible,
          backedUp: input.backedUp,
        },
      };
    } catch (error) {
      this.users = usersSnapshot;
      this.credentials = credsSnapshot;
      this.audits = auditsSnapshot;
      throw error;
    }
  }

  async recordAuditEvent(event: SafeAuditEventInput): Promise<void> {
    this.audits.push(event);
  }
}

describe('Passkey Registration Ceremony', () => {
  it('succeeds with normalized email, discoverable ES256/RS256 options, excluded credentials, and safe audit events', async () => {
    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };

    const { challengeId, options } = await createPasskeyRegistrationOptions(
      deps,
      { email: '  Alice.Dev@Example.COM  ', displayName: '  Alice Dev  ' },
      TEST_CTX,
    );

    assert.equal(options.rp.id, TEST_ENV.AUTH_RP_ID);
    assert.equal(options.rp.name, TEST_ENV.AUTH_RP_NAME);
    assert.equal(options.user.name, 'alice.dev@example.com');
    assert.equal(options.user.displayName, 'Alice Dev');
    assert.equal(options.attestation, 'none');
    assert.equal(options.authenticatorSelection?.residentKey, 'required');
    assert.equal(options.authenticatorSelection?.userVerification, 'required');
    assert.deepEqual(
      options.pubKeyCredParams.map((p) => p.alg),
      [COSEALG.ES256, COSEALG.RS256],
    );

    const attestation = createVirtualAttestationResponse({ challenge: options.challenge });
    const verified = await verifyPasskeyRegistration(
      deps,
      { challengeId, friendlyName: 'MacBook Touch ID', response: attestation },
      TEST_CTX,
    );

    assert.equal(verified.user.email, 'alice.dev@example.com');
    assert.equal(verified.user.displayName, 'Alice Dev');
    assert.equal(verified.credential.friendlyName, 'MacBook Touch ID');
    assert.equal(verified.credential.deviceType, 'multiDevice');
    assert.equal(verified.credential.backupEligible, true);

    const storedCred = repo.credentials.get(verified.credential.credentialId);
    assert(storedCred);
    assert(Buffer.isBuffer(storedCred.publicKey) && storedCred.publicKey.length > 0);
    assert.equal(
      repo.audits.some((a) => a.eventType === 'ACCOUNT_CREATED'),
      true,
    );
    for (const audit of repo.audits) {
      assert.equal('challenge' in (audit.metadata ?? {}), false);
      assert.equal('email' in (audit.metadata ?? {}), false);
    }

    // Calling options again for an existing user excludes their existing credential IDs without returning 409.
    const secondOpts = await createPasskeyRegistrationOptions(
      deps,
      { email: 'alice.dev@example.com', displayName: 'Alice Dev' },
      TEST_CTX,
    );
    assert.equal(secondOpts.options.excludeCredentials?.length, 1);
    assert.equal(secondOpts.options.excludeCredentials?.[0]?.id, verified.credential.credentialId);
  });

  it('rejects expired and reused challenges', async () => {
    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };

    // Expired challenge
    const expired = await createPasskeyRegistrationOptions(
      deps,
      { email: 'expired@example.com', displayName: 'Expired' },
      TEST_CTX,
    );
    const storedExpired = repo.challenges.get(expired.challengeId);
    assert(storedExpired);
    storedExpired.expiresAt = new Date(Date.now() - 1_000);

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId: expired.challengeId,
            response: createVirtualAttestationResponse({ challenge: expired.options.challenge }),
          },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );

    // Reused challenge after success
    const valid = await createPasskeyRegistrationOptions(
      deps,
      { email: 'reuse@example.com', displayName: 'Reuse' },
      TEST_CTX,
    );
    const attestation = createVirtualAttestationResponse({ challenge: valid.options.challenge });
    await verifyPasskeyRegistration(
      deps,
      { challengeId: valid.challengeId, response: attestation },
      TEST_CTX,
    );

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          { challengeId: valid.challengeId, response: attestation },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );
  });

  it('rejects wrong origin (both HTTP Origin header and WebAuthn clientDataJSON origin)', async () => {
    const badReq = new Request('https://auth.example.com/api/auth/register/options', {
      method: 'POST',
      headers: { origin: 'https://evil.example.com' },
    });
    assert.throws(() => assertValidOrigin(badReq, TEST_ENV), OriginForbiddenError);

    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };
    const { challengeId, options } = await createPasskeyRegistrationOptions(
      deps,
      { email: 'origin@example.com', displayName: 'Origin Test' },
      TEST_CTX,
    );

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId,
            response: createVirtualAttestationResponse({
              challenge: options.challenge,
              origin: 'https://evil.example.com',
            }),
          },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );
    assert.equal(repo.users.size, 0);
  });

  it('rejects wrong RP ID in authenticatorData', async () => {
    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };
    const { challengeId, options } = await createPasskeyRegistrationOptions(
      deps,
      { email: 'rpid@example.com', displayName: 'RP ID Test' },
      TEST_CTX,
    );

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId,
            response: createVirtualAttestationResponse({
              challenge: options.challenge,
              rpId: 'evil.example.com',
            }),
          },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );
    assert.equal(repo.users.size, 0);
  });

  it('rejects missing user verification (UV=0)', async () => {
    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };
    const { challengeId, options } = await createPasskeyRegistrationOptions(
      deps,
      { email: 'uv@example.com', displayName: 'UV Test' },
      TEST_CTX,
    );

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId,
            response: createVirtualAttestationResponse({
              challenge: options.challenge,
              userVerified: false,
            }),
          },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );
    assert.equal(repo.users.size, 0);
  });

  it('rejects duplicate credential ID and prevents unauthenticated takeover of existing email', async () => {
    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };
    const sharedCredentialBytes = crypto.randomBytes(32);

    const first = await createPasskeyRegistrationOptions(
      deps,
      { email: 'first@example.com', displayName: 'First User' },
      TEST_CTX,
    );
    await verifyPasskeyRegistration(
      deps,
      {
        challengeId: first.challengeId,
        response: createVirtualAttestationResponse({
          challenge: first.options.challenge,
          credentialIdBytes: sharedCredentialBytes,
        }),
      },
      TEST_CTX,
    );

    // Different email attempting to register the exact same credentialId
    const second = await createPasskeyRegistrationOptions(
      deps,
      { email: 'second@example.com', displayName: 'Second User' },
      TEST_CTX,
    );
    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId: second.challengeId,
            response: createVirtualAttestationResponse({
              challenge: second.options.challenge,
              credentialIdBytes: sharedCredentialBytes,
            }),
          },
          TEST_CTX,
        ),
      (err: unknown) =>
        err instanceof RegistrationServiceError &&
        err.status === 400 &&
        !err.message.toLowerCase().includes('duplicate'),
    );
    assert.equal(repo.users.size, 1);

    // Same email attempting unauthenticated registration cannot overwrite or hijack existing account
    const hijackAttempt = await createPasskeyRegistrationOptions(
      deps,
      { email: 'first@example.com', displayName: 'Attacker' },
      TEST_CTX,
    );
    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId: hijackAttempt.challengeId,
            response: createVirtualAttestationResponse({
              challenge: hijackAttempt.options.challenge,
            }),
          },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );
    assert.equal(repo.users.size, 1);
    assert.equal(repo.credentials.size, 1);
  });

  it('rejects malformed payloads with generic error messages', async () => {
    const repo = new InMemoryRegistrationStore();
    const deps = { repo, env: TEST_ENV };

    await assert.rejects(
      () =>
        createPasskeyRegistrationOptions(
          deps,
          { email: 'not-an-email', displayName: '' },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          { challengeId: 'not-a-uuid', response: { id: 'bad!' } },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );
  });

  it('rolls back user creation if credential persistence fails inside transaction', async () => {
    const repo = new InMemoryRegistrationStore();
    repo.failOnCredentialInsert = true;
    const deps = { repo, env: TEST_ENV };

    const { challengeId, options } = await createPasskeyRegistrationOptions(
      deps,
      { email: 'rollback@example.com', displayName: 'Rollback Test' },
      TEST_CTX,
    );

    await assert.rejects(
      () =>
        verifyPasskeyRegistration(
          deps,
          {
            challengeId,
            response: createVirtualAttestationResponse({ challenge: options.challenge }),
          },
          TEST_CTX,
        ),
      (err: unknown) => err instanceof RegistrationServiceError && err.status === 400,
    );

    assert.equal(repo.users.size, 0, 'Orphaned user row must be rolled back on credential failure');
    assert.equal(repo.credentials.size, 0);
  });
});
