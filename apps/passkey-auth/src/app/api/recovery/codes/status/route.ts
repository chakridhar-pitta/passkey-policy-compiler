import { getRecoveryCodeStatusForUser } from '@/lib/account/account-security-service';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

/**
 * GET /api/recovery/codes/status
 * Returns only counts and batch metadata for unused recovery codes; never returns plaintext codes.
 */
export async function GET(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'none' },
    async ({ actor, deps }) => {
      const status = await getRecoveryCodeStatusForUser(deps, actor);
      return {
        status: 200,
        body: status,
      };
    },
  );
}
