import type { NextResponse } from 'next/server';
import { handleRegistrationPost } from '@/lib/webauthn/registration-route-helper';
import { verifyPasskeyRegistration } from '@/lib/webauthn/registration-service';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/register/verify
 * Verifies WebAuthn registration attestation and persists verified user + public credential.
 * Does not create a login session or cookie.
 */
export async function POST(request: Request): Promise<NextResponse> {
  return handleRegistrationPost(request, async (rawBody, ctx, deps) => {
    const result = await verifyPasskeyRegistration(deps, rawBody, ctx);
    return {
      status: 201,
      body: {
        registered: true,
        ...result,
      },
    };
  });
}
