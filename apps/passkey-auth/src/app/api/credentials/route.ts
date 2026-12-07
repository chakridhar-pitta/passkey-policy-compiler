import { listUserPasskeys } from '@/lib/account/account-security-service';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * GET /api/credentials
 * Lists active registered passkeys for the signed-in user without exposing raw credential IDs or keys.
 */
export async function GET(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'none' },
    async ({ actor, deps }) => {
      const result = await listUserPasskeys(deps, actor);
      return {
        status: 200,
        body: result,
      };
    },
  );
}
