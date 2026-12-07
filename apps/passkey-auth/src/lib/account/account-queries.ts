import { and, desc, eq, gt, isNull, or } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import {
  auditEvents,
  opaqueSessions,
  recoveryCodes,
  webauthnCredentials,
} from '../../db/schema.ts';

export interface SafeCredentialSummary {
  id: string;
  friendlyName: string;
  deviceType: string;
  backupEligible: boolean;
  backedUp: boolean;
  transports: string[];
  lastUsedAt: string | null;
  createdAt: string;
}

export interface SafeAuditEventSummary {
  id: string;
  eventType: string;
  outcome: string;
  createdAt: string;
}

export interface AccountOverviewData {
  credentials: SafeCredentialSummary[];
  recoveryRemainingCount: number;
  activeSessionCount: number;
  auditEvents: SafeAuditEventSummary[];
}

/**
 * Fetches strictly non-secret account security metadata for an authenticated user.
 * Never returns credential public keys, credential raw IDs, session hashes, or recovery hashes.
 */
export async function getAccountOverviewForUser(userId: string): Promise<AccountOverviewData> {
  const db = await getDb();
  const now = new Date();

  const credentialRows = await db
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

  const recoveryRows = await db
    .select({ id: recoveryCodes.id })
    .from(recoveryCodes)
    .where(
      and(
        eq(recoveryCodes.userId, userId),
        isNull(recoveryCodes.usedAt),
        isNull(recoveryCodes.revokedAt),
        or(isNull(recoveryCodes.expiresAt), gt(recoveryCodes.expiresAt, now)),
      ),
    );

  const sessionRows = await db
    .select({ id: opaqueSessions.id })
    .from(opaqueSessions)
    .where(
      and(
        eq(opaqueSessions.userId, userId),
        isNull(opaqueSessions.revokedAt),
        gt(opaqueSessions.expiresAt, now),
        gt(opaqueSessions.absoluteExpiresAt, now),
      ),
    );

  const eventRows = await db
    .select({
      id: auditEvents.id,
      eventType: auditEvents.eventType,
      outcome: auditEvents.outcome,
      createdAt: auditEvents.createdAt,
    })
    .from(auditEvents)
    .where(eq(auditEvents.userId, userId))
    .orderBy(desc(auditEvents.createdAt))
    .limit(15);

  return {
    credentials: credentialRows.map((row) => ({
      id: row.id,
      friendlyName: row.friendlyName,
      deviceType: row.deviceType,
      backupEligible: row.backupEligible,
      backedUp: row.backedUp,
      transports: row.transports,
      lastUsedAt: row.lastUsedAt ? row.lastUsedAt.toISOString() : null,
      createdAt: row.createdAt.toISOString(),
    })),
    recoveryRemainingCount: recoveryRows.length,
    activeSessionCount: sessionRows.length,
    auditEvents: eventRows.map((row) => ({
      id: row.id,
      eventType: row.eventType,
      outcome: row.outcome,
      createdAt: row.createdAt.toISOString(),
    })),
  };
}
