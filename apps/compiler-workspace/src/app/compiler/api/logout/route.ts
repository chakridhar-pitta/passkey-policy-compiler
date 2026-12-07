import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import {
  AuthSessionError,
  assertValidSameOriginCsrf,
  buildClearSessionCookieHeader,
  hashSessionToken,
  parseSessionCookieFromRequest,
} from '@passkey-auth/auth-session';
import { postgresCompilerRepository, revokeSessionByTokenHash } from '@/db/session-store';
import { buildAuthSessionConfig } from '@/lib/auth/server-context';
import { logCompilerSecurityEvent } from '@/lib/security/logger';

export const dynamic = 'force-dynamic';

/**
 * POST /compiler/api/logout
 * Revokes the opaque server session and clears `__Host-session` on exact-origin CSRF check.
 */
export async function POST(request: Request): Promise<NextResponse> {
  const rawReqId = request.headers.get('x-request-id');
  const requestId =
    rawReqId && /^[A-Za-z0-9_-]{8,64}$/.test(rawReqId.trim())
      ? rawReqId.trim()
      : crypto.randomUUID();
  let config;
  try {
    config = buildAuthSessionConfig();
  } catch {
    return NextResponse.json(
      { error: { code: 'SERVICE_UNAVAILABLE', message: 'Service unavailable.', requestId } },
      { status: 503, headers: { 'X-Request-Id': requestId } },
    );
  }

  try {
    assertValidSameOriginCsrf(request, config);
  } catch (error) {
    if (error instanceof AuthSessionError) {
      logCompilerSecurityEvent('warn', 'compiler.logout.csrf_blocked', {
        requestId,
        reasonCode: error.code,
      });
      return NextResponse.json(
        { error: { code: error.code, message: error.message, requestId } },
        { status: error.status, headers: { 'X-Request-Id': requestId } },
      );
    }
    throw error;
  }

  const parsed = parseSessionCookieFromRequest(request);
  if (parsed.status === 'valid') {
    const tokenHash = hashSessionToken(parsed.token);
    const revoked = await revokeSessionByTokenHash(tokenHash, new Date());
    if (revoked) {
      await postgresCompilerRepository
        .recordAuditEvent({
          eventType: 'COMPILER_SESSION_LOGOUT',
          outcome: 'success',
          requestId,
        })
        .catch(() => {});
      logCompilerSecurityEvent('info', 'compiler.logout.revoked', { requestId });
    }
  }

  const response = NextResponse.json({ ok: true }, { status: 200 });
  response.headers.set('Set-Cookie', buildClearSessionCookieHeader(config));
  response.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  response.headers.set('X-Request-Id', requestId);
  return response;
}
