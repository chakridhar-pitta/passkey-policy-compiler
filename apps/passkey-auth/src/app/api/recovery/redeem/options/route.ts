import { createRecoveryRedeemOptions } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handlePublicSecurityPost } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/recovery/redeem/options
 * Verifies a rate-limited one-time recovery code against stored hashes and issues a
 * WebAuthn registration challenge so a replacement passkey must be enrolled immediately.
 */
export async function POST(request: Request) {
  return handlePublicSecurityPost(request, async ({ rawBody, ctx, deps }) => {
    const result = await createRecoveryRedeemOptions(deps, rawBody, ctx);
    return {
      status: 200,
      body: {
        challengeId: result.challengeId,
        options: result.options,
      },
      rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
    };
  });
}
