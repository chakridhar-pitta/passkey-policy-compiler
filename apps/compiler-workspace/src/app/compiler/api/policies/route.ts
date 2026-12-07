import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { listOwnerPolicies } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function GET(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, deps }) => {
      const result = await listOwnerPolicies(deps, auth);
      return NextResponse.json(result, { status: 200 });
    },
  );
}
