import type { AuthenticatorTransport, CredentialDeviceType } from '@simplewebauthn/server';
import { and, desc, eq, gt, isNull, ne, or, sql } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import {
  auditEvents,
  opaqueSessions,
  recoveryCodes,
  users,
  webauthnChallenges,
  webauthnCredentials,
} from '../../db/schema.ts';
import { sanitizeAuditMetadata, type SafeAuditEventInput } from '../audit/logger.ts';
import type { SafeAuditEventSummary, SafeCredentialSummary } from './account-queries.ts';
import {
  AccountCredentialConflictError,
  type AccountSecurityRepository,
  type ActiveRecoveryCodeRecord,
  type CompleteRecoveryRedeemInput,
  type CompleteStepUpInput,
  type PersistAdditionalCredentialInput,
  type RecoveryCodeStatusView,
  type RedeemRecoveryRepoResult,
  type RemovePasskeyRepoResult,
  type StoredAddOrRecoveryChallenge,
  type UserWebAuthnProfile,
} from './account-security-types.ts';
import type { StoredCredentialWithUser, StoredLoginChallenge } from '../webauthn/login-types.ts';
import type { ExistingCredentialRef } from '../webauthn/registration-types.ts';

function mapCredentialSummary(row: {
  id: string;
  friendlyName: string;
  deviceType: string;
  backupEligible: boolean;
  backedUp: boolean;
  transports: string[];
  lastUsedAt: Date | null;
  createdAt: Date;
}): SafeCredentialSummary {
  return {
    id: row.id,
    friendlyName: row.friendlyName,
    deviceType: row.deviceType,
    backupEligible: row.backupEligible,
    backedUp: row.backedUp,
    transports: row.transports,
    lastUsedAt: row.lastUsedAt ? row.lastUsedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export const drizzleAccountSecurityRepository: AccountSecurityRepository = {
  async findUserWebAuthnProfileById(userId: string): Promise<UserWebAuthnProfile | null> {
    const db = await getDb();
    const [user] = await db
      .select({
        id: users.id,
        handle: users.handle,
        displayName: users.displayName,
        webauthnUserId: users.webauthnUserId,
        status: users.status,
      })
      .from(users)
      .where(and(eq(users.id, userId), eq(users.status, 'active')))
      .limit(1);

    if (!user) {
      return null;
    }

    const creds = await db
      .select({
        credentialId: webauthnCredentials.credentialId,
        transports: webauthnCredentials.transports,
      })
      .from(webauthnCredentials)
      .where(and(eq(webauthnCredentials.userId, user.id), isNull(webauthnCredentials.revokedAt)));

    const credentials: ExistingCredentialRef[] = creds.map((cred) => ({
      credentialId: cred.credentialId,
      transports: cred.transports as AuthenticatorTransport[],
    }));

    return {
      id: user.id,
      handle: user.handle,
      displayName: user.displayName,
      webauthnUserId: user.webauthnUserId,
      status: user.status,
      credentials,
    };
  },

  async findUserWebAuthnProfileByHandle(handle: string): Promise<UserWebAuthnProfile | null> {
    const db = await getDb();
    const [user] = await db
      .select({
        id: users.id,
        handle: users.handle,
        displayName: users.displayName,
        webauthnUserId: users.webauthnUserId,
        status: users.status,
      })
      .from(users)
      .where(and(eq(users.handle, handle), eq(users.status, 'active')))
      .limit(1);

    if (!user) {
      return null;
    }

    const creds = await db
      .select({
        credentialId: webauthnCredentials.credentialId,
        transports: webauthnCredentials.transports,
      })
      .from(webauthnCredentials)
      .where(and(eq(webauthnCredentials.userId, user.id), isNull(webauthnCredentials.revokedAt)));

    const credentials: ExistingCredentialRef[] = creds.map((cred) => ({
      credentialId: cred.credentialId,
      transports: cred.transports as AuthenticatorTransport[],
    }));

    return {
      id: user.id,
      handle: user.handle,
      displayName: user.displayName,
      webauthnUserId: user.webauthnUserId,
      status: user.status,
      credentials,
    };
  },

  async listSafeCredentialsByUserId(userId: string): Promise<SafeCredentialSummary[]> {
    const db = await getDb();
    const rows = await db
      .select({
        id: webauthnCredentials.id,
        friendlyName: webauthnCredentials.friendlyName,
        deviceType: webauthnCredentials.deviceType,
        backupEligible: webauthnCredentials.backupEligible,
        backedUp: webauthnCredentials.backedUp,
        transports: webauthnCredentials.transports,
        lastUsedAt: webauthnCredentials.lastUsedAt,
        createdAt: webauthnCredentials.createdAt,
      })
      .from(webauthnCredentials)
      .where(and(eq(webauthnCredentials.userId, userId), isNull(webauthnCredentials.revokedAt)))
      .orderBy(desc(webauthnCredentials.createdAt));

    return rows.map(mapCredentialSummary);
  },

  async listSafeAuditEventsByUserId(userId: string, limit = 25): Promise<SafeAuditEventSummary[]> {
    const db = await getDb();
    const rows = await db
      .select({
        id: auditEvents.id,
        eventType: auditEvents.eventType,
        outcome: auditEvents.outcome,
        createdAt: auditEvents.createdAt,
      })
      .from(auditEvents)
      .where(eq(auditEvents.userId, userId))
      .orderBy(desc(auditEvents.createdAt))
      .limit(limit);

    return rows.map((row) => ({
      id: row.id,
      eventType: row.eventType,
      outcome: row.outcome,
      createdAt: row.createdAt.toISOString(),
    }));
  },

  async renameCredentialForUser(input: {
    userId: string;
    credentialRowId: string;
    friendlyName: string;
    sessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<SafeCredentialSummary | null> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      const [updated] = await tx
        .update(webauthnCredentials)
        .set({
          friendlyName: input.friendlyName,
          updatedAt: input.now,
        })
        .where(
          and(
            eq(webauthnCredentials.id, input.credentialRowId),
            eq(webauthnCredentials.userId, input.userId),
            isNull(webauthnCredentials.revokedAt),
          ),
        )
        .returning({
          id: webauthnCredentials.id,
          friendlyName: webauthnCredentials.friendlyName,
          deviceType: webauthnCredentials.deviceType,
          backupEligible: webauthnCredentials.backupEligible,
          backedUp: webauthnCredentials.backedUp,
          transports: webauthnCredentials.transports,
          lastUsedAt: webauthnCredentials.lastUsedAt,
          createdAt: webauthnCredentials.createdAt,
        });

      if (!updated) {
        return null;
      }

      await tx.insert(auditEvents).values({
        userId: input.userId,
        credentialId: updated.id,
        sessionId: input.sessionId,
        eventType: 'PASSKEY_RENAMED',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({ deviceType: updated.deviceType }),
      });

      return mapCredentialSummary(updated);
    });
  },

  async createUserBoundChallenge(input: {
    challenge: string;
    ceremonyType: 'step_up' | 'add_credential' | 'recovery_enroll';
    userId: string;
    webauthnUserId?: string;
    recoveryCodeId?: string;
    expiresAt: Date;
  }): Promise<{ id: string }> {
    const db = await getDb();
    const [row] = await db
      .insert(webauthnChallenges)
      .values({
        challenge: input.challenge,
        ceremonyType: input.ceremonyType,
        userId: input.userId,
        webauthnUserId: input.webauthnUserId ?? null,
        recoveryCodeId: input.recoveryCodeId ?? null,
        expiresAt: input.expiresAt,
      })
      .returning({ id: webauthnChallenges.id });

    if (!row) {
      throw new Error('Failed to persist WebAuthn challenge.');
    }

    return row;
  },

  async consumeStepUpChallenge(
    challengeId: string,
    userId: string,
    now: Date,
  ): Promise<StoredLoginChallenge | null> {
    const db = await getDb();
    const [consumed] = await db
      .update(webauthnChallenges)
      .set({ consumedAt: now })
      .where(
        and(
          eq(webauthnChallenges.id, challengeId),
          eq(webauthnChallenges.ceremonyType, 'step_up'),
          eq(webauthnChallenges.userId, userId),
          isNull(webauthnChallenges.consumedAt),
          gt(webauthnChallenges.expiresAt, now),
        ),
      )
      .returning({
        id: webauthnChallenges.id,
        challenge: webauthnChallenges.challenge,
        ceremonyType: webauthnChallenges.ceremonyType,
        userId: webauthnChallenges.userId,
        expiresAt: webauthnChallenges.expiresAt,
        consumedAt: webauthnChallenges.consumedAt,
      });

    return consumed ?? null;
  },

  async consumeAddCredentialChallenge(
    challengeId: string,
    userId: string,
    now: Date,
  ): Promise<StoredAddOrRecoveryChallenge | null> {
    const db = await getDb();
    const [consumed] = await db
      .update(webauthnChallenges)
      .set({ consumedAt: now })
      .where(
        and(
          eq(webauthnChallenges.id, challengeId),
          eq(webauthnChallenges.ceremonyType, 'add_credential'),
          eq(webauthnChallenges.userId, userId),
          isNull(webauthnChallenges.consumedAt),
          gt(webauthnChallenges.expiresAt, now),
        ),
      )
      .returning({
        id: webauthnChallenges.id,
        challenge: webauthnChallenges.challenge,
        ceremonyType: webauthnChallenges.ceremonyType,
        userId: webauthnChallenges.userId,
        recoveryCodeId: webauthnChallenges.recoveryCodeId,
        webauthnUserId: webauthnChallenges.webauthnUserId,
        expiresAt: webauthnChallenges.expiresAt,
        consumedAt: webauthnChallenges.consumedAt,
      });

    return consumed ?? null;
  },

  async consumeRecoveryEnrollChallenge(
    challengeId: string,
    now: Date,
  ): Promise<StoredAddOrRecoveryChallenge | null> {
    const db = await getDb();
    const [consumed] = await db
      .update(webauthnChallenges)
      .set({ consumedAt: now })
      .where(
        and(
          eq(webauthnChallenges.id, challengeId),
          eq(webauthnChallenges.ceremonyType, 'recovery_enroll'),
          isNull(webauthnChallenges.consumedAt),
          gt(webauthnChallenges.expiresAt, now),
        ),
      )
      .returning({
        id: webauthnChallenges.id,
        challenge: webauthnChallenges.challenge,
        ceremonyType: webauthnChallenges.ceremonyType,
        userId: webauthnChallenges.userId,
        recoveryCodeId: webauthnChallenges.recoveryCodeId,
        webauthnUserId: webauthnChallenges.webauthnUserId,
        expiresAt: webauthnChallenges.expiresAt,
        consumedAt: webauthnChallenges.consumedAt,
      });

    return consumed ?? null;
  },

  async findActiveCredentialForUserById(
    credentialId: string,
    userId: string,
  ): Promise<StoredCredentialWithUser | null> {
    const db = await getDb();
    const [row] = await db
      .select({
        credentialRecordId: webauthnCredentials.id,
        credentialId: webauthnCredentials.credentialId,
        publicKey: webauthnCredentials.publicKey,
        signCount: webauthnCredentials.signCount,
        transports: webauthnCredentials.transports,
        deviceType: webauthnCredentials.deviceType,
        backedUp: webauthnCredentials.backedUp,
        userId: users.id,
        handle: users.handle,
        displayName: users.displayName,
        webauthnUserId: users.webauthnUserId,
        userStatus: users.status,
      })
      .from(webauthnCredentials)
      .innerJoin(users, eq(webauthnCredentials.userId, users.id))
      .where(
        and(
          eq(webauthnCredentials.credentialId, credentialId),
          eq(webauthnCredentials.userId, userId),
          isNull(webauthnCredentials.revokedAt),
        ),
      )
      .limit(1);

    if (!row) {
      return null;
    }

    return {
      credentialRecordId: row.credentialRecordId,
      credentialId: row.credentialId,
      publicKey: row.publicKey,
      signCount: row.signCount,
      transports: row.transports as AuthenticatorTransport[],
      deviceType: row.deviceType as CredentialDeviceType,
      backedUp: row.backedUp,
      user: {
        id: row.userId,
        handle: row.handle,
        displayName: row.displayName,
        webauthnUserId: row.webauthnUserId,
        status: row.userStatus,
      },
    };
  },

  async completeStepUpLogin(input: CompleteStepUpInput): Promise<{ sessionId: string }> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      await tx
        .update(webauthnCredentials)
        .set({
          signCount: input.nextSignCount,
          lastUsedAt: input.authTime,
          deviceType: input.deviceType,
          backedUp: input.backedUp,
          updatedAt: input.authTime,
        })
        .where(eq(webauthnCredentials.id, input.credentialRecordId));

      // Rotate the verified session token and set fresh authTime = now.
      await tx
        .update(opaqueSessions)
        .set({ revokedAt: input.authTime })
        .where(and(eq(opaqueSessions.id, input.priorSessionId), isNull(opaqueSessions.revokedAt)));

      const [createdSession] = await tx
        .insert(opaqueSessions)
        .values({
          userId: input.userId,
          tokenHash: input.newTokenHash,
          credentialId: input.credentialRecordId,
          authTime: input.authTime,
          lastSeenAt: input.authTime,
          expiresAt: input.expiresAt,
          absoluteExpiresAt: input.absoluteExpiresAt,
          ipHmac: input.ipHmac,
          userAgentHash: input.userAgentHash,
        })
        .returning({ id: opaqueSessions.id });

      if (!createdSession) {
        throw new Error('Failed to create rotated step-up session.');
      }

      if (input.counterAnomaly) {
        await tx.insert(auditEvents).values({
          userId: input.userId,
          credentialId: input.credentialRecordId,
          sessionId: createdSession.id,
          eventType: 'PASSKEY_COUNTER_ANOMALY',
          outcome: 'success',
          requestId: input.requestId,
          ipHmac: input.ipHmac,
          metadata: sanitizeAuditMetadata({
            storedCounter: input.counterAnomaly.storedCounter,
            receivedCounter: input.counterAnomaly.newCounter,
            syncedPasskey: true,
          }),
        });
      }

      await tx.insert(auditEvents).values({
        userId: input.userId,
        credentialId: input.credentialRecordId,
        sessionId: createdSession.id,
        eventType: 'STEP_UP_SUCCESS',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({ deviceType: input.deviceType, backedUp: input.backedUp }),
      });

      return { sessionId: createdSession.id };
    });
  },

  async persistAdditionalCredential(
    input: PersistAdditionalCredentialInput,
  ): Promise<SafeCredentialSummary> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      const [existingCredential] = await tx
        .select({ id: webauthnCredentials.id })
        .from(webauthnCredentials)
        .where(eq(webauthnCredentials.credentialId, input.credentialId))
        .limit(1);

      if (existingCredential) {
        throw new AccountCredentialConflictError();
      }

      const [created] = await tx
        .insert(webauthnCredentials)
        .values({
          userId: input.userId,
          credentialId: input.credentialId,
          publicKey: input.publicKey,
          signCount: input.signCount,
          transports: input.transports,
          backupEligible: input.backupEligible,
          backedUp: input.backedUp,
          deviceType: input.deviceType,
          authenticatorAttachment: input.authenticatorAttachment,
          aaguid: input.aaguid,
          friendlyName: input.friendlyName,
        })
        .returning({
          id: webauthnCredentials.id,
          friendlyName: webauthnCredentials.friendlyName,
          deviceType: webauthnCredentials.deviceType,
          backupEligible: webauthnCredentials.backupEligible,
          backedUp: webauthnCredentials.backedUp,
          transports: webauthnCredentials.transports,
          lastUsedAt: webauthnCredentials.lastUsedAt,
          createdAt: webauthnCredentials.createdAt,
        });

      if (!created) {
        throw new Error('Failed to store additional passkey.');
      }

      await tx.insert(auditEvents).values({
        userId: input.userId,
        credentialId: created.id,
        sessionId: input.sessionId,
        eventType: 'PASSKEY_ADDED',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({
          deviceType: input.deviceType,
          backedUp: input.backedUp,
          backupEligible: input.backupEligible,
        }),
      });

      return mapCredentialSummary(created);
    });
  },

  async removeCredentialForUser(input: {
    userId: string;
    credentialRowId: string;
    sessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<RemovePasskeyRepoResult> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      // Serialize concurrent passkey deletions per user row.
      await tx.select({ id: users.id }).from(users).where(eq(users.id, input.userId)).for('update');

      const activeCreds = await tx
        .select({ id: webauthnCredentials.id })
        .from(webauthnCredentials)
        .where(
          and(eq(webauthnCredentials.userId, input.userId), isNull(webauthnCredentials.revokedAt)),
        );

      const targetExists = activeCreds.some((cred) => cred.id === input.credentialRowId);
      if (!targetExists) {
        return { status: 'not_found' };
      }

      const activeRecoveryRows = await tx
        .select({ id: recoveryCodes.id })
        .from(recoveryCodes)
        .where(
          and(
            eq(recoveryCodes.userId, input.userId),
            isNull(recoveryCodes.usedAt),
            isNull(recoveryCodes.revokedAt),
            or(isNull(recoveryCodes.expiresAt), gt(recoveryCodes.expiresAt, input.now)),
          ),
        );

      const isLastCredential = activeCreds.length <= 1;
      if (isLastCredential && activeRecoveryRows.length === 0) {
        await tx.insert(auditEvents).values({
          userId: input.userId,
          credentialId: input.credentialRowId,
          sessionId: input.sessionId,
          eventType: 'PASSKEY_REMOVE_BLOCKED',
          outcome: 'blocked',
          requestId: input.requestId,
          ipHmac: input.ipHmac,
          metadata: sanitizeAuditMetadata({ reasonCode: 'LAST_CREDENTIAL_NO_RECOVERY_CODES' }),
        });
        return { status: 'last_credential_protected' };
      }

      const [revoked] = await tx
        .update(webauthnCredentials)
        .set({
          revokedAt: input.now,
          updatedAt: input.now,
        })
        .where(
          and(
            eq(webauthnCredentials.id, input.credentialRowId),
            eq(webauthnCredentials.userId, input.userId),
            isNull(webauthnCredentials.revokedAt),
          ),
        )
        .returning({ id: webauthnCredentials.id });

      if (!revoked) {
        return { status: 'not_found' };
      }

      const remainingPasskeys = Math.max(0, activeCreds.length - 1);
      await tx.insert(auditEvents).values({
        userId: input.userId,
        credentialId: revoked.id,
        sessionId: input.sessionId,
        eventType: 'PASSKEY_REMOVED',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({
          remainingPasskeys,
          hasRecoveryCodes: activeRecoveryRows.length > 0,
        }),
      });

      return { status: 'removed', remainingPasskeys };
    });
  },

  async revokeOtherSessionsForUser(input: {
    userId: string;
    currentSessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<{ revokedCount: number }> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      const revokedRows = await tx
        .update(opaqueSessions)
        .set({ revokedAt: input.now })
        .where(
          and(
            eq(opaqueSessions.userId, input.userId),
            ne(opaqueSessions.id, input.currentSessionId),
            isNull(opaqueSessions.revokedAt),
          ),
        )
        .returning({ id: opaqueSessions.id });

      await tx.insert(auditEvents).values({
        userId: input.userId,
        sessionId: input.currentSessionId,
        eventType: 'SESSIONS_REVOKED_OTHERS',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({ revokedCount: revokedRows.length }),
      });

      return { revokedCount: revokedRows.length };
    });
  },

  async getRecoveryCodeStatus(userId: string, now: Date): Promise<RecoveryCodeStatusView> {
    const db = await getDb();
    const activeRows = await db
      .select({
        id: recoveryCodes.id,
        batchVersion: recoveryCodes.batchVersion,
      })
      .from(recoveryCodes)
      .where(
        and(
          eq(recoveryCodes.userId, userId),
          isNull(recoveryCodes.usedAt),
          isNull(recoveryCodes.revokedAt),
          or(isNull(recoveryCodes.expiresAt), gt(recoveryCodes.expiresAt, now)),
        ),
      );

    const [latestRow] = await db
      .select({
        batchVersion: recoveryCodes.batchVersion,
        createdAt: recoveryCodes.createdAt,
      })
      .from(recoveryCodes)
      .where(eq(recoveryCodes.userId, userId))
      .orderBy(desc(recoveryCodes.batchVersion), desc(recoveryCodes.createdAt))
      .limit(1);

    return {
      remainingCount: activeRows.length,
      batchVersion: latestRow?.batchVersion ?? 0,
      lastGeneratedAt: latestRow ? latestRow.createdAt.toISOString() : null,
    };
  },

  async replaceRecoveryCodesForUser(input: {
    userId: string;
    sessionId: string;
    codeHashes: string[];
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<{ batchVersion: number; remainingCount: number; generatedAt: Date }> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      await tx.select({ id: users.id }).from(users).where(eq(users.id, input.userId)).for('update');

      await tx
        .update(recoveryCodes)
        .set({ revokedAt: input.now })
        .where(
          and(
            eq(recoveryCodes.userId, input.userId),
            isNull(recoveryCodes.usedAt),
            isNull(recoveryCodes.revokedAt),
          ),
        );

      const [maxBatchRow] = await tx
        .select({
          maxBatch: sql<number>`COALESCE(MAX(${recoveryCodes.batchVersion}), 0)`,
        })
        .from(recoveryCodes)
        .where(eq(recoveryCodes.userId, input.userId));

      const nextBatchVersion = Number(maxBatchRow?.maxBatch ?? 0) + 1;

      await tx.insert(recoveryCodes).values(
        input.codeHashes.map((codeHash) => ({
          userId: input.userId,
          codeHash,
          batchVersion: nextBatchVersion,
          createdAt: input.now,
        })),
      );

      await tx.insert(auditEvents).values({
        userId: input.userId,
        sessionId: input.sessionId,
        eventType: 'RECOVERY_CODES_GENERATED',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({
          batchVersion: nextBatchVersion,
          issuedCount: input.codeHashes.length,
        }),
      });

      return {
        batchVersion: nextBatchVersion,
        remainingCount: input.codeHashes.length,
        generatedAt: input.now,
      };
    });
  },

  async findActiveRecoveryCodesByUserId(
    userId: string,
    now: Date,
  ): Promise<ActiveRecoveryCodeRecord[]> {
    const db = await getDb();
    return db
      .select({
        id: recoveryCodes.id,
        codeHash: recoveryCodes.codeHash,
      })
      .from(recoveryCodes)
      .where(
        and(
          eq(recoveryCodes.userId, userId),
          isNull(recoveryCodes.usedAt),
          isNull(recoveryCodes.revokedAt),
          or(isNull(recoveryCodes.expiresAt), gt(recoveryCodes.expiresAt, now)),
        ),
      );
  },

  async completeRecoveryRedeem(
    input: CompleteRecoveryRedeemInput,
  ): Promise<RedeemRecoveryRepoResult> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      await tx.select({ id: users.id }).from(users).where(eq(users.id, input.userId)).for('update');

      // Atomically consume the recovery code once; fail cleanly if already used or revoked.
      const [consumedCode] = await tx
        .update(recoveryCodes)
        .set({ usedAt: input.authTime })
        .where(
          and(
            eq(recoveryCodes.id, input.recoveryCodeId),
            eq(recoveryCodes.userId, input.userId),
            isNull(recoveryCodes.usedAt),
            isNull(recoveryCodes.revokedAt),
            or(isNull(recoveryCodes.expiresAt), gt(recoveryCodes.expiresAt, input.authTime)),
          ),
        )
        .returning({ id: recoveryCodes.id });

      if (!consumedCode) {
        return { status: 'code_unavailable' };
      }

      const [existingCredential] = await tx
        .select({ id: webauthnCredentials.id })
        .from(webauthnCredentials)
        .where(eq(webauthnCredentials.credentialId, input.credentialId))
        .limit(1);

      if (existingCredential) {
        throw new AccountCredentialConflictError();
      }

      const [createdCredential] = await tx
        .insert(webauthnCredentials)
        .values({
          userId: input.userId,
          credentialId: input.credentialId,
          publicKey: input.publicKey,
          signCount: input.signCount,
          transports: input.transports,
          backupEligible: input.backupEligible,
          backedUp: input.backedUp,
          deviceType: input.deviceType,
          authenticatorAttachment: input.authenticatorAttachment,
          aaguid: input.aaguid,
          friendlyName: input.friendlyName,
        })
        .returning({
          id: webauthnCredentials.id,
          friendlyName: webauthnCredentials.friendlyName,
          deviceType: webauthnCredentials.deviceType,
          backupEligible: webauthnCredentials.backupEligible,
          backedUp: webauthnCredentials.backedUp,
          transports: webauthnCredentials.transports,
          lastUsedAt: webauthnCredentials.lastUsedAt,
          createdAt: webauthnCredentials.createdAt,
        });

      if (!createdCredential) {
        throw new Error('Failed to store recovery-enrolled passkey.');
      }

      // Revoke ALL prior sessions for the recovered account before issuing a fresh session.
      const revokedSessions = await tx
        .update(opaqueSessions)
        .set({ revokedAt: input.authTime })
        .where(and(eq(opaqueSessions.userId, input.userId), isNull(opaqueSessions.revokedAt)))
        .returning({ id: opaqueSessions.id });

      const [createdSession] = await tx
        .insert(opaqueSessions)
        .values({
          userId: input.userId,
          tokenHash: input.newTokenHash,
          credentialId: createdCredential.id,
          authTime: input.authTime,
          lastSeenAt: input.authTime,
          expiresAt: input.expiresAt,
          absoluteExpiresAt: input.absoluteExpiresAt,
          ipHmac: input.ipHmac,
          userAgentHash: input.userAgentHash,
        })
        .returning({ id: opaqueSessions.id });

      if (!createdSession) {
        throw new Error('Failed to issue post-recovery session.');
      }

      const remainingRecoveryRows = await tx
        .select({ id: recoveryCodes.id })
        .from(recoveryCodes)
        .where(
          and(
            eq(recoveryCodes.userId, input.userId),
            isNull(recoveryCodes.usedAt),
            isNull(recoveryCodes.revokedAt),
            or(isNull(recoveryCodes.expiresAt), gt(recoveryCodes.expiresAt, input.authTime)),
          ),
        );

      await tx.insert(auditEvents).values({
        userId: input.userId,
        credentialId: createdCredential.id,
        sessionId: createdSession.id,
        eventType: 'RECOVERY_REDEEMED',
        outcome: 'success',
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({
          revokedPriorSessions: revokedSessions.length,
          remainingRecoveryCount: remainingRecoveryRows.length,
          deviceType: createdCredential.deviceType,
        }),
      });

      return {
        status: 'redeemed',
        sessionId: createdSession.id,
        credential: mapCredentialSummary(createdCredential),
        remainingRecoveryCodes: remainingRecoveryRows.length,
        revokedSessionsCount: revokedSessions.length,
      };
    });
  },

  async recordAuditEvent(event: SafeAuditEventInput): Promise<void> {
    const db = await getDb();
    await db.insert(auditEvents).values({
      userId: event.userId ?? null,
      eventType: event.eventType,
      outcome: event.outcome,
      credentialId: event.credentialId ?? null,
      sessionId: event.sessionId ?? null,
      requestId: event.requestId,
      ipHmac: event.ipHmac,
      metadata: sanitizeAuditMetadata(event.metadata),
    });
  },
};
