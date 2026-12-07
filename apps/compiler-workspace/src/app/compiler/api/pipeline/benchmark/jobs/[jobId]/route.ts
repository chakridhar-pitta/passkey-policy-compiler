import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import {
  deleteUserBenchmarkJob,
  getUserBenchmarkJobDetail,
} from '@/lib/compiler/benchmark-service';

export const dynamic = 'force-dynamic';

export async function GET(
  request: Request,
  context: { params: Promise<{ jobId: string }> },
): Promise<NextResponse> {
  const { jobId } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, deps }) => {
      const result = await getUserBenchmarkJobDetail(deps, auth, jobId);
      const res = NextResponse.json(result, { status: 200 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ jobId: string }> },
): Promise<NextResponse> {
  const { jobId } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, requestId, deps }) => {
      const result = await deleteUserBenchmarkJob(deps, auth, jobId, requestId);
      const res = NextResponse.json(result, { status: 200 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}
