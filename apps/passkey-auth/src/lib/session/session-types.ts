import type { SafeAuditEventInput } from '../audit/logger.ts';

export interface ActiveSessionRecord {
  sessionId: string;
  userId: string;
  handle: string;
  displayName: string;
  userStatus: string;
  authTime: Date;
  lastSeenAt: Date;
  expiresAt: Date;
  absoluteExpiresAt: Date;
  revokedAt: Date | null;
}

export interface SessionRepository {
  findSessionByTokenHash(tokenHash: string): Promise<ActiveSessionRecord | null>;
  touchSession(sessionId: string, lastSeenAt: Date, expiresAt: Date): Promise<void>;
  revokeSessionByTokenHash(
    tokenHash: string,
    revokedAt: Date,
  ): Promise<{ sessionId: string; userId: string } | null>;
  recordAuditEvent(event: SafeAuditEventInput): Promise<void>;
}
