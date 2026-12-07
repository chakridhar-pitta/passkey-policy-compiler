import { verifyStepUpCeremony } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/step-up/verify
 * Verifies a fresh user-verified passkey assertion, rotates the session token, and refreshes authTime.
 */
export async function POST(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'required' },
    async ({ actor, rawBody, ctx, deps }) => {
      const result = await verifyStepUpCeremony(deps, actor, rawBody, ctx);
      return {
        status: 200,
        body: {
          verified: result.verified,
          session: {
            ...result.session,
            stepUpValid: true,
          },
        },
        setCookieHeader: result.setCookieHeader,
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}
