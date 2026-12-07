import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getEnv } from '@/env';
import { logSecurityEvent } from '@/lib/security/logger';
import {
  OriginForbiddenError,
  assertValidOrigin,
  extractClientIp,
  hashClientIp,
} from '@/lib/security/origin';
import { drizzleSessionRepository } from '@/lib/session/drizzle-session-repo';
import { logoutAuthenticatedSession } from '@/lib/session/session-service';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/logout
 * Revokes the current opaque server-side session and clears the session cookie.
 */
export async function POST(request: Request): Promise<NextResponse> {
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

  try {
    assertValidOrigin(request, env);
  } catch (error) {
    if (error instanceof OriginForbiddenError) {
      logSecurityEvent('warn', 'ORIGIN_FORBIDDEN', {
        requestId,
        method: request.method,
        path: '/api/auth/logout',
      });
      return NextResponse.json(
        {
          error: {
            code: 'ORIGIN_FORBIDDEN',
            message: 'Request origin is not permitted.',
            requestId,
          },
        },
        { status: 403 },
      );
    }
    throw error;
  }

  const ip = extractClientIp(request, env.TRUSTED_PROXY_COUNT);
  const ipHmac = hashClientIp(ip, env.AUDIT_HASH_KEY);

  const result = await logoutAuthenticatedSession(
    { repo: drizzleSessionRepository, env },
    request,
    { requestId, ipHmac },
  );

  const response = NextResponse.json({ ok: result.ok }, { status: 200 });
  response.headers.set('Set-Cookie', result.clearCookieHeader);
  return response;
}
