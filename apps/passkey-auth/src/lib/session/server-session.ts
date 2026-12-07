import { cookies } from 'next/headers';
import { getEnv } from '../../env.ts';
import { drizzleSessionRepository } from './drizzle-session-repo.ts';
import { getSessionCookieName, hashSessionToken } from './session-cookie.ts';

export interface ServerSessionContext {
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
}

/**
 * Resolves the authenticated server-side session from the HttpOnly cookie for Server Components.
 * Returns null if unauthenticated, revoked, idle-expired, or absolute-expired.
 */
export async function getServerSession(): Promise<ServerSessionContext | null> {
  let env: ReturnType<typeof getEnv>;
  try {
    env = getEnv();
  } catch {
    return null;
  }

  const cookieStore = await cookies();
  const cookieName = getSessionCookieName(env);
  const rawToken = cookieStore.get(cookieName)?.value;

  if (!rawToken || !/^[A-Za-z0-9_-]{32,128}$/.test(rawToken)) {
    return null;
  }

  const tokenHash = hashSessionToken(rawToken);
  const record = await drizzleSessionRepository.findSessionByTokenHash(tokenHash);
  if (!record || record.revokedAt !== null || record.userStatus !== 'active') {
    return null;
  }

  const now = new Date();
  const nowMs = now.getTime();
  if (record.expiresAt.getTime() <= nowMs || record.absoluteExpiresAt.getTime() <= nowMs) {
    return null;
  }

  const nextIdleMs = Math.min(
    nowMs + env.SESSION_IDLE_TTL_SECONDS * 1000,
    record.absoluteExpiresAt.getTime(),
  );
  const nextExpiresAt = new Date(nextIdleMs);
  await drizzleSessionRepository.touchSession(record.sessionId, now, nextExpiresAt);

  return {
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
  };
}
