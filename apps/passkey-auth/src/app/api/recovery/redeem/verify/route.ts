import { verifyRecoveryRedeem } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handlePublicSecurityPost } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/recovery/redeem/verify
 * Completes recovery-code redemption after verifying immediate enrollment of a new passkey:
 * burns the recovery code, revokes all prior sessions, audits, and starts a fresh session.
 */
export async function POST(request: Request) {
  return handlePublicSecurityPost(request, async ({ rawBody, ctx, deps }) => {
    const result = await verifyRecoveryRedeem(deps, rawBody, ctx);
    return {
      status: 200,
      body: {
        user: result.user,
        credential: result.credential,
        remainingRecoveryCodes: result.remainingRecoveryCodes,
        revokedSessionsCount: result.revokedSessionsCount,
        session: result.session,
      },
      setCookieHeader: result.setCookieHeader,
      rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
    };
  });
}
