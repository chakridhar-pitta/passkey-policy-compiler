import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { getUserBenchmarkJobResults } from '@/lib/compiler/benchmark-service';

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
      const url = new URL(request.url);
      const result = await getUserBenchmarkJobResults(
        deps,
        auth,
        jobId,
        url.searchParams.get('status'),
      );
      const res = NextResponse.json(result, { status: 200 });
      res.headers.set('Cache-Control', 'private, no-store');
      return res;
    },
  );
}
