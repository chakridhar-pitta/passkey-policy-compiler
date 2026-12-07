import { verifyAddPasskey } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/credentials/register/verify
 * Verifies attestation and attaches an additional discoverable passkey to the authenticated account.
 */
export async function POST(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'required' },
    async ({ actor, rawBody, ctx, deps }) => {
      const result = await verifyAddPasskey(deps, actor, rawBody, ctx);
      return {
        status: 201,
        body: {
          credential: result.credential,
        },
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}
