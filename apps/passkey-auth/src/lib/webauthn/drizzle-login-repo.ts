import type { AuthenticatorTransport, CredentialDeviceType } from '@simplewebauthn/server';
import { and, eq, gt, isNull } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import {
  auditEvents,
  opaqueSessions,
  users,
  webauthnChallenges,
  webauthnCredentials,
} from '../../db/schema.ts';
import { sanitizeAuditMetadata, type SafeAuditEventInput } from '../audit/logger.ts';
import type {
  CompleteLoginInput,
  LoginRepository,
  StoredCredentialWithUser,
  StoredLoginChallenge,
} from './login-types.ts';

export const drizzleLoginRepository: LoginRepository = {
  async findActiveCredentialsByHandle(handle: string) {
    const db = await getDb();
    const rows = await db
      .select({
        id: webauthnCredentials.credentialId,
        transports: webauthnCredentials.transports,
      })
      .from(webauthnCredentials)
      .innerJoin(users, eq(webauthnCredentials.userId, users.id))
      .where(
        and(
          eq(users.handle, handle),
          eq(users.status, 'active'),
          isNull(webauthnCredentials.revokedAt),
        ),
      );

    return rows.map((row) => ({
      id: row.id,
      transports: row.transports as AuthenticatorTransport[],
    }));
  },

  async createLoginChallenge(input: {
    challenge: string;
    expiresAt: Date;
  }): Promise<{ id: string }> {
    const db = await getDb();
    const [row] = await db
      .insert(webauthnChallenges)
      .values({
        challenge: input.challenge,
        ceremonyType: 'login',
        expiresAt: input.expiresAt,
      })
      .returning({ id: webauthnChallenges.id });

    if (!row) {
      throw new Error('Failed to persist WebAuthn login challenge.');
    }

    return row;
  },

  async consumeLoginChallenge(
    challengeId: string,
    now: Date,
  ): Promise<StoredLoginChallenge | null> {
    const db = await getDb();
    const [consumed] = await db
      .update(webauthnChallenges)
      .set({ consumedAt: now })
      .where(
        and(
          eq(webauthnChallenges.id, challengeId),
          eq(webauthnChallenges.ceremonyType, 'login'),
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

  async findActiveCredentialById(credentialId: string): Promise<StoredCredentialWithUser | null> {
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

  async completeAuthenticatedLogin(input: CompleteLoginInput): Promise<{ sessionId: string }> {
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

      // Rotate existing session if caller already presented an active session cookie.
      if (input.priorTokenHash) {
        await tx
          .update(opaqueSessions)
          .set({ revokedAt: input.authTime })
          .where(
            and(
              eq(opaqueSessions.tokenHash, input.priorTokenHash),
              isNull(opaqueSessions.revokedAt),
            ),
          );
      }

      const [sessionRow] = await tx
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

      if (!sessionRow) {
        throw new Error('Failed to create opaque session.');
      }

      await tx.insert(auditEvents).values({
        userId: input.userId,
        eventType: 'LOGIN_SUCCESS',
        outcome: 'success',
        credentialId: input.credentialRecordId,
        sessionId: sessionRow.id,
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({
          deviceType: input.deviceType,
          backedUp: input.backedUp,
          rotatedPriorSession: input.priorTokenHash !== null,
        }),
      });

      if (input.counterAnomaly) {
        await tx.insert(auditEvents).values({
          userId: input.userId,
          eventType: 'PASSKEY_COUNTER_ANOMALY',
          outcome: 'success',
          credentialId: input.credentialRecordId,
          sessionId: sessionRow.id,
          requestId: input.requestId,
          ipHmac: input.ipHmac,
          metadata: sanitizeAuditMetadata({
            syncedPasskey: true,
            storedCounter: input.counterAnomaly.storedCounter,
            newCounter: input.counterAnomaly.newCounter,
          }),
        });
      }

      return { sessionId: sessionRow.id };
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
