import { revokeOtherUserSessions } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/logout-all
 * Revokes all other active sessions for the authenticated user after fresh passkey verification.
 */
export async function POST(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'optional' },
    async ({ actor, ctx, deps }) => {
      const result = await revokeOtherUserSessions(deps, actor, ctx);
      return {
        status: 200,
        body: {
          ok: result.ok,
          revokedCount: result.revokedCount,
        },
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}
