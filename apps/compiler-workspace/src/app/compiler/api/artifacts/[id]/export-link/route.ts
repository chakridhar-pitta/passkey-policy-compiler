import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { issueTimedArtifactDownloadUrl } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'optional' },
    async ({ auth, requestId, deps }) => {
      const issued = await issueTimedArtifactDownloadUrl(deps, auth, id, requestId);
      return NextResponse.json(issued, { status: 200 });
    },
  );
}
