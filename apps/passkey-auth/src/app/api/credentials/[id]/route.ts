import { removeUserPasskey, renameUserPasskey } from '@/lib/account/account-security-service';
import { buildRateLimitHeaders } from '@/lib/rate-limit/limiter';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * PATCH /api/credentials/[id]
 * Updates the display label of an active passkey owned by the signed-in user.
 */
export async function PATCH(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'required' },
    async ({ actor, rawBody, ctx, deps }) => {
      const result = await renameUserPasskey(deps, actor, id, rawBody, ctx);
      return {
        status: 200,
        body: {
          credential: result.credential,
        },
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}

/**
 * DELETE /api/credentials/[id]
 * Revokes an active passkey owned by the signed-in user after fresh passkey verification.
 * Blocks removing the final passkey unless verified one-time recovery codes exist.
 */
export async function DELETE(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'none' },
    async ({ actor, ctx, deps }) => {
      const result = await removeUserPasskey(deps, actor, id, ctx);
      return {
        status: 200,
        body: {
          ok: result.ok,
          remainingPasskeys: result.remainingPasskeys,
        },
        rateLimitHeaders: buildRateLimitHeaders(result.rateLimit),
      };
    },
  );
}
