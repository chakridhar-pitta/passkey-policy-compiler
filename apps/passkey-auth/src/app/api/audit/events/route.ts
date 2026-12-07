import { z } from 'zod';
import { listUserAuditEvents } from '@/lib/account/account-security-service';
import { handleAuthenticatedSecurityRoute } from '@/lib/security/api-guard';

export const dynamic = 'force-dynamic';

const auditQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(50).default(25),
});

/**
 * GET /api/audit/events
 * Returns recent sanitized security audit events for the authenticated user.
 */
export async function GET(request: Request) {
  return handleAuthenticatedSecurityRoute(
    request,
    { parseBody: 'none' },
    async ({ actor, deps }) => {
      const url = new URL(request.url);
      const parsedQuery = auditQuerySchema.safeParse({
        limit: url.searchParams.get('limit') ?? undefined,
      });
      const limit = parsedQuery.success ? parsedQuery.data.limit : 25;
      const result = await listUserAuditEvents({ ...deps }, actor);
      return {
        status: 200,
        body: {
          events: result.events.slice(0, limit),
        },
      };
    },
  );
}
