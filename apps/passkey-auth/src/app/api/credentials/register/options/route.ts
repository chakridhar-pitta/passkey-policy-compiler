import { createAddPasskeyOptions } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/credentials/register/options
 * Generates WebAuthn registration options to add another discoverable passkey (requires step-up).
 */
export async function POST(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'optional' },
    async ({ actor, rawBody, ctx, deps }) => {
      const result = await createAddPasskeyOptions(deps, actor, rawBody, ctx);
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
