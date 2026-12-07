import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import {
  deleteUserPipelineRun,
  getUserPipelineRunDetail,
} from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function GET(
  request: Request,
  context: { params: Promise<{ runId: string }> },
): Promise<NextResponse> {
  const { runId } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, deps }) => {
      const result = await getUserPipelineRunDetail(deps, auth, runId);
      return NextResponse.json(result, { status: 200 });
    },
  );
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ runId: string }> },
): Promise<NextResponse> {
  const { runId } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, requestId, deps }) => {
      const result = await deleteUserPipelineRun(deps, auth, runId, requestId);
      return NextResponse.json(result, { status: 200 });
    },
  );
}
