import type { NextResponse } from 'next/server';
import { handleRegistrationPost } from '@/lib/webauthn/registration-route-helper';
import { createPasskeyRegistrationOptions } from '@/lib/webauthn/registration-service';

export const dynamic = 'force-dynamic';

/**
 * POST /api/auth/register/options
 * Issues discoverable passkey registration options and stores a single-use server challenge.
 */
export async function POST(request: Request): Promise<NextResponse> {
  return handleRegistrationPost(request, async (rawBody, ctx, deps) => {
    const body = await createPasskeyRegistrationOptions(deps, rawBody, ctx);
    return { body, status: 200 };
  });
}
