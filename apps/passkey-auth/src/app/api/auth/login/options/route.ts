import type { NextResponse } from 'next/server';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleLoginPost } from '@/lib/webauthn/login-route-helper';
import { createPasskeyLoginOptions } from '@/lib/webauthn/login-service';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/login/options
 * Issues discoverable passkey authentication options (allowCredentials omitted for usernameless flow).
 */
export async function POST(request: Request): Promise<NextResponse> {
  return handleLoginPost(request, { allowEmptyBody: true }, async (rawBody, ctx, deps) => {
    const { challengeId, options, rateLimit } = await createPasskeyLoginOptions(deps, rawBody, ctx);
    return {
      status: 200,
      body: { challengeId, options },
      rateLimitHeaders: buildRateLimitHeaders(rateLimit),
    };
  });
}
