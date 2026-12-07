import { createStepUpOptions } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/step-up/options
 * Issues a user-bound WebAuthn authentication challenge with required user verification.
 */
export async function POST(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'optional' },
    async ({ actor, ctx, deps }) => {
      const result = await createStepUpOptions(deps, actor, ctx);
      return {
        status: 200,
        body: {
          challengeId: result.challengeId,
          options: result.options,
        },
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}
