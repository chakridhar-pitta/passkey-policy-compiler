import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { listUserPipelineRuns } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function GET(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, deps }) => {
      const url = new URL(request.url);
      const result = await listUserPipelineRuns(deps, auth, {
        limitRaw: url.searchParams.get('limit'),
        cursorRaw: url.searchParams.get('cursor'),
      });
      return NextResponse.json(result, { status: 200 });
    },
  );
}
