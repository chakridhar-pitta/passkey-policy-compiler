import { and, isNull, lte, or } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import {
  opaqueSessions,
  rateLimitEvents,
  recoveryCodes,
  webauthnChallenges,
} from '../../db/schema.ts';
import { logSecurityEvent } from '../security/logger.ts';

export interface CleanupOptions {
  now?: Date;
  /** Grace window before deleting expired/revoked sessions (default: 24 hours). */
  sessionRetentionMs?: number;
  /** Grace window before deleting used/revoked recovery codes (default: 30 days). */
  recoveryRetentionMs?: number;
  /** Grace window before deleting already-consumed challenges (default: 1 hour). */
  consumedChallengeRetentionMs?: number;
}

export interface CleanupSummary {
  deletedChallenges: number;
  deletedSessions: number;
  deletedRateLimits: number;
  deletedRecoveryCodes: number;
}

const DEFAULT_SESSION_RETENTION_MS = 24 * 60 * 60 * 1000;
const DEFAULT_RECOVERY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const DEFAULT_CONSUMED_CHALLENGE_RETENTION_MS = 60 * 60 * 1000;

/**
 * Purges expired WebAuthn challenges, expired/revoked sessions, expired rate-limit buckets,
 * and expired/used recovery-code tombstones while preserving active user records.
 */
export async function purgeExpiredSecurityRecords(
  options: CleanupOptions = {},
): Promise<CleanupSummary> {
  const db = await getDb();
  const now = options.now ?? new Date();
  const consumedCutoff = new Date(
    now.getTime() -
      (options.consumedChallengeRetentionMs ?? DEFAULT_CONSUMED_CHALLENGE_RETENTION_MS),
  );
  const sessionCutoff = new Date(
    now.getTime() - (options.sessionRetentionMs ?? DEFAULT_SESSION_RETENTION_MS),
  );
  const recoveryCutoff = new Date(
    now.getTime() - (options.recoveryRetentionMs ?? DEFAULT_RECOVERY_RETENTION_MS),
  );

  const deletedChallenges = await db
    .delete(webauthnChallenges)
    .where(
      or(
        lte(webauthnChallenges.expiresAt, now),
        lte(webauthnChallenges.consumedAt, consumedCutoff),
      ),
    )
    .returning({ id: webauthnChallenges.id });

  const deletedSessions = await db
    .delete(opaqueSessions)
    .where(
      or(
        lte(opaqueSessions.expiresAt, sessionCutoff),
        lte(opaqueSessions.absoluteExpiresAt, sessionCutoff),
        lte(opaqueSessions.revokedAt, sessionCutoff),
      ),
    )
    .returning({ id: opaqueSessions.id });

  const deletedRateLimits = await db
    .delete(rateLimitEvents)
    .where(
      and(
        lte(rateLimitEvents.expiresAt, now),
        or(isNull(rateLimitEvents.blockedUntil), lte(rateLimitEvents.blockedUntil, now)),
      ),
    )
    .returning({ id: rateLimitEvents.id });

  const deletedRecoveryCodes = await db
    .delete(recoveryCodes)
    .where(
      or(
        lte(recoveryCodes.usedAt, recoveryCutoff),
        lte(recoveryCodes.revokedAt, recoveryCutoff),
        lte(recoveryCodes.expiresAt, recoveryCutoff),
      ),
    )
    .returning({ id: recoveryCodes.id });

  const summary: CleanupSummary = {
    deletedChallenges: deletedChallenges.length,
    deletedSessions: deletedSessions.length,
    deletedRateLimits: deletedRateLimits.length,
    deletedRecoveryCodes: deletedRecoveryCodes.length,
  };

  logSecurityEvent('info', 'SECURITY_CLEANUP_COMPLETED', { ...summary });
  return summary;
}
