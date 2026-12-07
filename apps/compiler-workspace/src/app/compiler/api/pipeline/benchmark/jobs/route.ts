import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import {
  listUserBenchmarkJobs,
  startUserBenchmarkJob,
} from '@/lib/compiler/benchmark-service';

export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'optional' },
    async ({ auth, requestId, deps }) => {
      const result = await startUserBenchmarkJob(deps, auth, requestId);
      const res = NextResponse.json(result, { status: 202 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}

export async function GET(request: Request): Promise<NextResponse> {
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, deps }) => {
      const url = new URL(request.url);
      const result = await listUserBenchmarkJobs(deps, auth, {
        limitRaw: url.searchParams.get('limit'),
        cursorRaw: url.searchParams.get('cursor'),
      });
      const res = NextResponse.json(result, { status: 200 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}
