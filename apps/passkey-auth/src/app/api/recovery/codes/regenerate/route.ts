import { regenerateRecoveryCodesForUser } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * POST /api/recovery/codes/regenerate
 * Generates a fresh 10-code CSPRNG recovery-code batch after fresh passkey verification,
 * stores only keyed hashes, revokes prior unused codes, and returns plaintext codes once.
 */
export async function POST(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'optional' },
    async ({ actor, ctx, deps }) => {
      const result = await regenerateRecoveryCodesForUser(deps, actor, ctx);
      return {
        status: 201,
        body: {
          batchVersion: result.batchVersion,
          codes: result.codes,
          remainingCount: result.remainingCount,
          generatedAt: result.generatedAt,
        },
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}
