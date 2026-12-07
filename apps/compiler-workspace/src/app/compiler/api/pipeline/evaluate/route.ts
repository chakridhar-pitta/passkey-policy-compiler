import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { evaluatePipelinePasswordForUserRun } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'required' },
    async ({ auth, rawBody, requestId, deps }) => {
      const result = await evaluatePipelinePasswordForUserRun(deps, auth, rawBody, requestId);
      const res = NextResponse.json(result, { status: 200 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}
