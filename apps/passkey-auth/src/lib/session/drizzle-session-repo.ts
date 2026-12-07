import { and, eq, isNull } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import { auditEvents, opaqueSessions, users } from '../../db/schema.ts';
import { sanitizeAuditMetadata, type SafeAuditEventInput } from '../audit/logger.ts';
import type { ActiveSessionRecord, SessionRepository } from './session-types.ts';

export const drizzleSessionRepository: SessionRepository = {
  async findSessionByTokenHash(tokenHash: string): Promise<ActiveSessionRecord | null> {
    const db = await getDb();
    const [row] = await db
      .select({
        sessionId: opaqueSessions.id,
        userId: opaqueSessions.userId,
        handle: users.handle,
        displayName: users.displayName,
        userStatus: users.status,
        authTime: opaqueSessions.authTime,
        lastSeenAt: opaqueSessions.lastSeenAt,
        expiresAt: opaqueSessions.expiresAt,
        absoluteExpiresAt: opaqueSessions.absoluteExpiresAt,
        revokedAt: opaqueSessions.revokedAt,
      })
      .from(opaqueSessions)
      .innerJoin(users, eq(opaqueSessions.userId, users.id))
      .where(eq(opaqueSessions.tokenHash, tokenHash))
      .limit(1);

    return row ?? null;
  },

  async touchSession(sessionId: string, lastSeenAt: Date, expiresAt: Date): Promise<void> {
    const db = await getDb();
    await db
      .update(opaqueSessions)
      .set({ lastSeenAt, expiresAt })
      .where(and(eq(opaqueSessions.id, sessionId), isNull(opaqueSessions.revokedAt)));
  },

  async revokeSessionByTokenHash(
    tokenHash: string,
    revokedAt: Date,
  ): Promise<{ sessionId: string; userId: string } | null> {
    const db = await getDb();
    const [revoked] = await db
      .update(opaqueSessions)
      .set({ revokedAt })
      .where(and(eq(opaqueSessions.tokenHash, tokenHash), isNull(opaqueSessions.revokedAt)))
      .returning({
        sessionId: opaqueSessions.id,
        userId: opaqueSessions.userId,
      });

    return revoked ?? null;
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
