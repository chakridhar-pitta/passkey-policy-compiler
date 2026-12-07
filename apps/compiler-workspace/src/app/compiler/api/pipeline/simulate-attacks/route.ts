import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { simulateAttacksForUserRun } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'required' },
    async ({ auth, rawBody, requestId, deps }) => {
      const result = await simulateAttacksForUserRun(deps, auth, rawBody, requestId);
      return NextResponse.json(result, { status: 200 });
    },
  );
}
