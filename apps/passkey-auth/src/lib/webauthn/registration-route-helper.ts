import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getEnv } from '../../env.ts';
import { logSecurityEvent } from '../security/logger.ts';
import {
  OriginForbiddenError,
  assertValidOrigin,
  extractClientIp,
  hashClientIp,
} from '../security/origin.ts';
import { drizzleRegistrationRepository } from './drizzle-registration-repo.ts';
import { RegistrationServiceError, type RegistrationContext } from './registration-service.ts';

function registrationErrorResponse(
  status: number,
  code: string,
  message: string,
  requestId: string,
): NextResponse {
  return NextResponse.json(
    {
      error: {
        code,
        message,
        requestId,
      },
    },
    { status },
  );
}

/**
 * Validates request origin/content-type, reads JSON safely, and runs a registration handler.
 */
export async function handleRegistrationPost<T>(
  request: Request,
  handler: (
    rawBody: unknown,
    ctx: RegistrationContext,
    deps: {
      repo: typeof drizzleRegistrationRepository;
      env: ReturnType<typeof getEnv>;
    },
  ) => Promise<{ body: T; status: number }>,
): Promise<NextResponse> {
  const requestId = crypto.randomUUID();

  let env: ReturnType<typeof getEnv>;
  try {
    env = getEnv();
  } catch {
    return registrationErrorResponse(
      503,
      'SERVICE_UNAVAILABLE',
      'Passkey registration service is temporarily unavailable.',
      requestId,
    );
  }

  try {
    assertValidOrigin(request, env);
  } catch (error) {
    if (error instanceof OriginForbiddenError) {
      logSecurityEvent('warn', 'ORIGIN_FORBIDDEN', {
        requestId,
        method: request.method,
        path: new URL(request.url).pathname,
      });
      return registrationErrorResponse(
        403,
        'ORIGIN_FORBIDDEN',
        'Request origin is not permitted.',
        requestId,
      );
    }
    throw error;
  }

  const contentType = request.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    return registrationErrorResponse(
      400,
      'INVALID_CONTENT_TYPE',
      'Requests must use application/json.',
      requestId,
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return registrationErrorResponse(
      400,
      'MALFORMED_JSON',
      'Request body must be valid JSON.',
      requestId,
    );
  }

  const ip = extractClientIp(request, env.TRUSTED_PROXY_COUNT);
  const ipHmac = hashClientIp(ip, env.AUDIT_HASH_KEY);

  try {
    const result = await handler(
      rawBody,
      { requestId, ipHmac },
      { repo: drizzleRegistrationRepository, env },
    );
    return NextResponse.json(result.body, { status: result.status });
  } catch (error) {
    if (error instanceof RegistrationServiceError) {
      return registrationErrorResponse(error.status, error.code, error.message, requestId);
    }

    logSecurityEvent('error', 'UNHANDLED_REGISTRATION_ROUTE_ERROR', {
      requestId,
      errorName: error instanceof Error ? error.name : 'UnknownError',
    });
    return registrationErrorResponse(
      500,
      'REGISTRATION_FAILED',
      'Unable to process passkey registration right now. Please try again.',
      requestId,
    );
  }
}
