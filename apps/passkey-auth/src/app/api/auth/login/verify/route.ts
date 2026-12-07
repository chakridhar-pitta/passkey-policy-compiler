import type { NextResponse } from 'next/server';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleLoginPost } from '@/lib/webauthn/login-route-helper';
import { verifyPasskeyLogin } from '@/lib/webauthn/login-service';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/login/verify
 * Verifies WebAuthn assertion, rotates session, and sets an HttpOnly opaque session cookie.
 */
export async function POST(request: Request): Promise<NextResponse> {
  return handleLoginPost(request, { allowEmptyBody: false }, async (rawBody, ctx, deps) => {
    const result = await verifyPasskeyLogin(deps, rawBody, ctx);
    return {
      status: 200,
      body: {
        authenticated: true,
        user: result.user,
        session: result.session,
      },
      setCookieHeader: result.setCookieHeader,
      rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
    };
  });
}
