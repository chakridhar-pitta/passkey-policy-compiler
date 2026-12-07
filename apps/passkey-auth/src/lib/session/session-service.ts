import type { AppEnv } from '../../env.ts';
import {
  buildClearSessionCookieHeader,
  buildSessionSetCookieHeader,
  extractSessionTokenFromRequest,
  hashSessionToken,
} from './session-cookie.ts';
import type { SessionRepository } from './session-types.ts';

export interface SessionServiceDeps {
  repo: SessionRepository;
  env: Pick<
    AppEnv,
    'NODE_ENV' | 'AUTH_ORIGIN' | 'SESSION_IDLE_TTL_SECONDS' | 'SESSION_ABSOLUTE_TTL_SECONDS'
  >;
}

export interface SessionContext {
  requestId: string;
  ipHmac: string;
  now?: Date;
}

export interface AuthenticatedSessionView {
  authenticated: true;
  user: {
    id: string;
    email: string;
    displayName: string;
  };
  session: {
    id: string;
    authTime: string;
    expiresAt: string;
    absoluteExpiresAt: string;
  };
  setCookieHeader: string;
}

/**
 * Validates the opaque session cookie against hashed server state and extends sliding idle expiry
 * within the configured absolute lifetime ceiling.
 */
export async function resolveAuthenticatedSession(
  deps: SessionServiceDeps,
  request: Request,
  now = new Date(),
): Promise<AuthenticatedSessionView | null> {
  const rawToken = extractSessionTokenFromRequest(request, deps.env);
  if (!rawToken) {
    return null;
  }

  const tokenHash = hashSessionToken(rawToken);
  const record = await deps.repo.findSessionByTokenHash(tokenHash);
  if (!record || record.revokedAt !== null || record.userStatus !== 'active') {
    return null;
  }

  const nowMs = now.getTime();
  if (record.expiresAt.getTime() <= nowMs || record.absoluteExpiresAt.getTime() <= nowMs) {
    return null;
  }

  const nextIdleMs = Math.min(
    nowMs + deps.env.SESSION_IDLE_TTL_SECONDS * 1000,
    record.absoluteExpiresAt.getTime(),
  );
  const nextExpiresAt = new Date(nextIdleMs);
  await deps.repo.touchSession(record.sessionId, now, nextExpiresAt);

  const maxAgeSeconds = Math.max(1, Math.floor((nextIdleMs - nowMs) / 1000));
  const setCookieHeader = buildSessionSetCookieHeader(rawToken, maxAgeSeconds, deps.env);

  return {
    authenticated: true,
    user: {
      id: record.userId,
      email: record.handle,
      displayName: record.displayName,
    },
    session: {
      id: record.sessionId,
      authTime: record.authTime.toISOString(),
      expiresAt: nextExpiresAt.toISOString(),
      absoluteExpiresAt: record.absoluteExpiresAt.toISOString(),
    },
    setCookieHeader,
  };
}

/**
 * Revokes the caller's opaque session in PostgreSQL (if active) and emits a LOGOUT audit event.
 */
export async function logoutAuthenticatedSession(
  deps: SessionServiceDeps,
  request: Request,
  ctx: SessionContext,
): Promise<{ ok: true; clearCookieHeader: string; revoked: boolean }> {
  const now = ctx.now ?? new Date();
  const rawToken = extractSessionTokenFromRequest(request, deps.env);
  let revoked = false;

  if (rawToken) {
    const tokenHash = hashSessionToken(rawToken);
    const rev = await deps.repo.revokeSessionByTokenHash(tokenHash, now);
    if (rev) {
      revoked = true;
      await deps.repo.recordAuditEvent({
        userId: rev.userId,
        sessionId: rev.sessionId,
        eventType: 'LOGOUT',
        outcome: 'success',
        requestId: ctx.requestId,
        ipHmac: ctx.ipHmac,
        metadata: { reason: 'user_logout' },
      });
    }
  }

  return {
    ok: true,
    revoked,
    clearCookieHeader: buildClearSessionCookieHeader(deps.env),
  };
}
