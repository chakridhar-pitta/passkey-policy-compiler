import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { cancelUserBenchmarkJob } from '@/lib/compiler/benchmark-service';

export const dynamic = 'force-dynamic';

export async function POST(
  request: Request,
  context: { params: Promise<{ jobId: string }> },
): Promise<NextResponse> {
  const { jobId } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'optional' },
    async ({ auth, requestId, deps }) => {
      const result = await cancelUserBenchmarkJob(deps, auth, jobId, requestId);
      const res = NextResponse.json(result, { status: 200 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}
