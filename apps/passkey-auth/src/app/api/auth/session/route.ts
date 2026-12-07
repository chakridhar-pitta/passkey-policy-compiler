import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getEnv } from '@/env';
import { isStepUpFresh } from '@/lib/account/account-security-service';
import { drizzleSessionRepository } from '@/lib/session/drizzle-session-repo';
import {
  buildClearSessionCookieHeader,
  extractSessionTokenFromRequest,
} from '@/lib/session/session-cookie';
import { resolveAuthenticatedSession } from '@/lib/session/session-service';

export const dynamic = 'force-dynamic';

/**
 * GET /api/auth/session
 * Validates the opaque HttpOnly session cookie against PostgreSQL and refreshes sliding idle TTL.
 */
export async function GET(request: Request): Promise<NextResponse> {
  const requestId = crypto.randomUUID();

  let env: ReturnType<typeof getEnv>;
  try {
    env = getEnv();
  } catch {
    return NextResponse.json(
      {
        error: {
          code: 'SERVICE_UNAVAILABLE',
          message: 'Session service is temporarily unavailable.',
          requestId,
        },
      },
      { status: 503 },
    );
  }

  const resolved = await resolveAuthenticatedSession(
    { repo: drizzleSessionRepository, env },
    request,
  );

  if (!resolved) {
    const response = NextResponse.json(
      {
        error: {
          code: 'UNAUTHENTICATED',
          message: 'Authentication required.',
          requestId,
        },
      },
      { status: 401 },
    );
    if (extractSessionTokenFromRequest(request, env)) {
      response.headers.set('Set-Cookie', buildClearSessionCookieHeader(env));
    }
    return response;
  }

  const response = NextResponse.json(
    {
      authenticated: resolved.authenticated,
      user: resolved.user,
      session: {
        ...resolved.session,
        stepUpValid: isStepUpFresh(new Date(resolved.session.authTime)),
      },
    },
    { status: 200 },
  );
  response.headers.set('Set-Cookie', resolved.setCookieHeader);
  return response;
}
