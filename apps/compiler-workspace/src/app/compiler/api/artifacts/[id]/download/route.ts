import { NextResponse } from 'next/server';
import { handleProtectedCompilerApi } from '@/lib/auth/server-context';
import { authorizeAndReadArtifactDownload } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  return handleProtectedCompilerApi(
    request,
    { allowedRoles: ['user', 'admin'], parseBody: 'none' },
    async ({ auth, requestId, deps }) => {
      const url = new URL(request.url);
      const artifact = await authorizeAndReadArtifactDownload(deps, auth, {
        artifactId: id,
        expiresRaw: url.searchParams.get('expires'),
        sigRaw: url.searchParams.get('sig'),
        requestId,
      });

      return new NextResponse(new Uint8Array(artifact.content), {
        status: 200,
        headers: {
          'Content-Type': 'text/x-c++src; charset=utf-8',
          'Content-Disposition': `attachment; filename="${artifact.filename}"`,
          'X-Artifact-SHA256': artifact.sha256Hex,
          'Cache-Control': 'no-store, no-cache, must-revalidate, private',
        },
      });
    },
  );
}
