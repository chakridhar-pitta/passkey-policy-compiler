import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { getAdminGovernanceDiagnostics } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function GET(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['admin'], parseBody: 'none' },
    async ({ auth, requestId, deps }) => {
      const summary = await getAdminGovernanceDiagnostics(deps, auth, requestId);
      return NextResponse.json(summary, { status: 200 });
    },
  );
}
