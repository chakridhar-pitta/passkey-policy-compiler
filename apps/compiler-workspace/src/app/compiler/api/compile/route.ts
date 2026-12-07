import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { compileAndSaveUserPolicy } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'required' },
    async ({ auth, rawBody, requestId, deps }) => {
      const compiled = await compileAndSaveUserPolicy(deps, auth, rawBody, requestId);
      return NextResponse.json(compiled, { status: 201 });
    },
  );
}
