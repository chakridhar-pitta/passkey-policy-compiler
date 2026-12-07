import type { AuthenticatorTransport } from '@simplewebauthn/server';
import { and, eq, gt, isNull, sql } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import {
  auditEvents,
  compilerUserRoles,
  users,
  webauthnChallenges,
  webauthnCredentials,
} from '../../db/schema.ts';
import { sanitizeAuditMetadata, type SafeAuditEventInput } from '../audit/logger.ts';
import {
  type CreateSignupChallengeInput,
  type ExistingCredentialRef,
  type PersistRegistrationInput,
  type PersistedRegistrationResult,
  RegistrationConflictError,
  type RegistrationRepository,
  type StoredSignupChallenge,
} from './registration-types.ts';

export const drizzleRegistrationRepository: RegistrationRepository = {
  async findExistingAccountByHandle(handle: string) {
    const db = await getDb();
    const [existingUser] = await db
      .select({ id: users.id, webauthnUserId: users.webauthnUserId })
      .from(users)
      .where(eq(users.handle, handle))
      .limit(1);

    if (!existingUser) {
      return null;
    }

    const creds = await db
      .select({
        credentialId: webauthnCredentials.credentialId,
        transports: webauthnCredentials.transports,
      })
      .from(webauthnCredentials)
      .where(
        and(eq(webauthnCredentials.userId, existingUser.id), isNull(webauthnCredentials.revokedAt)),
      );

    const mapped: ExistingCredentialRef[] = creds.map((cred) => ({
      credentialId: cred.credentialId,
      transports: cred.transports as AuthenticatorTransport[],
    }));

    return {
      webauthnUserId: existingUser.webauthnUserId,
      credentials: mapped,
    };
  },

  async createSignupChallenge(input: CreateSignupChallengeInput): Promise<{ id: string }> {
    const db = await getDb();
    const [row] = await db
      .insert(webauthnChallenges)
      .values({
        challenge: input.challenge,
        ceremonyType: 'signup',
        pendingHandle: input.pendingHandle,
        pendingDisplayName: input.pendingDisplayName,
        webauthnUserId: input.webauthnUserId,
        expiresAt: input.expiresAt,
      })
      .returning({ id: webauthnChallenges.id });

    if (!row) {
      throw new Error('Failed to persist WebAuthn signup challenge.');
    }

    return row;
  },

  async consumeSignupChallenge(challengeId: string): Promise<StoredSignupChallenge | null> {
    const db = await getDb();
    const [consumed] = await db
      .update(webauthnChallenges)
      .set({ consumedAt: sql`NOW()` })
      .where(
        and(
          eq(webauthnChallenges.id, challengeId),
          eq(webauthnChallenges.ceremonyType, 'signup'),
          isNull(webauthnChallenges.consumedAt),
          gt(webauthnChallenges.expiresAt, sql`NOW()`),
        ),
      )
      .returning({
        id: webauthnChallenges.id,
        challenge: webauthnChallenges.challenge,
        ceremonyType: webauthnChallenges.ceremonyType,
        pendingHandle: webauthnChallenges.pendingHandle,
        pendingDisplayName: webauthnChallenges.pendingDisplayName,
        webauthnUserId: webauthnChallenges.webauthnUserId,
        expiresAt: webauthnChallenges.expiresAt,
        consumedAt: webauthnChallenges.consumedAt,
      });

    return consumed ?? null;
  },

  async persistVerifiedRegistration(
    input: PersistRegistrationInput,
  ): Promise<PersistedRegistrationResult> {
    const db = await getDb();

    return db.transaction(async (tx) => {
      const [existingUser] = await tx
        .select({ id: users.id })
        .from(users)
        .where(eq(users.handle, input.handle))
        .limit(1);

      if (existingUser) {
        throw new RegistrationConflictError();
      }

      const [existingCredential] = await tx
        .select({ id: webauthnCredentials.id })
        .from(webauthnCredentials)
        .where(eq(webauthnCredentials.credentialId, input.credentialId))
        .limit(1);

      if (existingCredential) {
        throw new RegistrationConflictError();
      }

      const [createdUser] = await tx
        .insert(users)
        .values({
          handle: input.handle,
          webauthnUserId: input.webauthnUserId,
          displayName: input.displayName,
          status: 'active',
        })
        .returning({
          id: users.id,
          handle: users.handle,
          displayName: users.displayName,
        });

      if (!createdUser) {
        throw new Error('Failed to create user record.');
      }

      const [createdCredential] = await tx
        .insert(webauthnCredentials)
        .values({
          userId: createdUser.id,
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
          credentialId: webauthnCredentials.credentialId,
          friendlyName: webauthnCredentials.friendlyName,
          deviceType: webauthnCredentials.deviceType,
          backupEligible: webauthnCredentials.backupEligible,
          backedUp: webauthnCredentials.backedUp,
        });

      if (!createdCredential) {
        throw new Error('Failed to create credential record.');
      }

      // Provision least-privilege standard compiler role atomically on signup; never grants admin.
      await tx
        .insert(compilerUserRoles)
        .values({
          userId: createdUser.id,
          role: 'user',
        })
        .onConflictDoNothing({ target: compilerUserRoles.userId });

      await tx.insert(auditEvents).values({
        userId: createdUser.id,
        eventType: 'ACCOUNT_CREATED',
        outcome: 'success',
        credentialId: createdCredential.id,
        requestId: input.requestId,
        ipHmac: input.ipHmac,
        metadata: sanitizeAuditMetadata({
          deviceType: input.deviceType,
          backupEligible: input.backupEligible,
          backedUp: input.backedUp,
          aaguid: input.aaguid,
        }),
      });

      return {
        user: {
          id: createdUser.id,
          email: createdUser.handle,
          displayName: createdUser.displayName,
        },
        credential: {
          id: createdCredential.id,
          credentialId: createdCredential.credentialId,
          friendlyName: createdCredential.friendlyName,
          deviceType: input.deviceType,
          backupEligible: createdCredential.backupEligible,
          backedUp: createdCredential.backedUp,
        },
      };
    });
  },

  async recordAuditEvent(event: SafeAuditEventInput): Promise<void> {
    const db = await getDb();
    await db.insert(auditEvents).values({
      userId: event.userId ?? null,
      eventType: event.eventType,
      outcome: event.outcome,
      credentialId: null,
      sessionId: event.sessionId ?? null,
      requestId: event.requestId,
      ipHmac: event.ipHmac,
      metadata: sanitizeAuditMetadata(event.metadata),
    });
  },
};
