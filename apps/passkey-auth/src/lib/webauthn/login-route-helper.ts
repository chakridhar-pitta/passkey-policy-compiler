import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getEnv } from '../../env.ts';
import { buildRateLimitHeaders, drizzleRateLimitStore } from '../rate-limit/limiter.ts';
import { logSecurityEvent } from '../security/logger.ts';
import {
  OriginForbiddenError,
  assertValidOrigin,
  extractClientIp,
  hashClientIp,
} from '../security/origin.ts';
import { extractSessionTokenFromRequest } from '../session/session-cookie.ts';
import { drizzleLoginRepository } from './drizzle-login-repo.ts';
import { LoginServiceError, type LoginRequestContext } from './login-service.ts';

function loginErrorResponse(
  status: number,
  code: string,
  message: string,
  requestId: string,
  headers?: Record<string, string>,
): NextResponse {
  return NextResponse.json(
    {
      error: {
        code,
        message,
        requestId,
      },
    },
    { status, ...(headers ? { headers } : {}) },
  );
}

export async function handleLoginPost<T>(
  request: Request,
  options: { allowEmptyBody: boolean },
  handler: (
    rawBody: unknown,
    ctx: LoginRequestContext,
    deps: {
      repo: typeof drizzleLoginRepository;
      rateLimiter: typeof drizzleRateLimitStore;
      env: ReturnType<typeof getEnv>;
    },
  ) => Promise<{
    body: T;
    status: number;
    setCookieHeader?: string;
    rateLimitHeaders: Record<string, string>;
  }>,
): Promise<NextResponse> {
  const requestId = crypto.randomUUID();

  let env: ReturnType<typeof getEnv>;
  try {
    env = getEnv();
  } catch {
    return loginErrorResponse(
      503,
      'SERVICE_UNAVAILABLE',
      'Passkey sign-in service is temporarily unavailable.',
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
      return loginErrorResponse(
        403,
        'ORIGIN_FORBIDDEN',
        'Request origin is not permitted.',
        requestId,
      );
    }
    throw error;
  }

  let rawBody: unknown = {};
  const textBody = await request.text();
  if (textBody.trim().length > 0) {
    const contentType = request.headers.get('content-type') ?? '';
    if (!contentType.toLowerCase().includes('application/json')) {
      return loginErrorResponse(
        400,
        'INVALID_CONTENT_TYPE',
        'Requests must use application/json.',
        requestId,
      );
    }
    try {
      rawBody = JSON.parse(textBody) as unknown;
    } catch {
      return loginErrorResponse(
        400,
        'MALFORMED_JSON',
        'Request body must be valid JSON.',
        requestId,
      );
    }
  } else if (!options.allowEmptyBody) {
    return loginErrorResponse(400, 'MALFORMED_JSON', 'Request body must be valid JSON.', requestId);
  }

  const ip = extractClientIp(request, env.TRUSTED_PROXY_COUNT);
  const ipHmac = hashClientIp(ip, env.AUDIT_HASH_KEY);
  const userAgent = request.headers.get('user-agent') ?? 'unknown';
  const priorSessionToken = extractSessionTokenFromRequest(request, env);

  try {
    const result = await handler(
      rawBody,
      { requestId, ipHmac, userAgent, priorSessionToken },
      { repo: drizzleLoginRepository, rateLimiter: drizzleRateLimitStore, env },
    );
    const response = NextResponse.json(result.body, {
      status: result.status,
      headers: result.rateLimitHeaders,
    });
    if (result.setCookieHeader) {
      response.headers.set('Set-Cookie', result.setCookieHeader);
    }
    return response;
  } catch (error) {
    if (error instanceof LoginServiceError) {
      const headers = error.rateLimit ? buildRateLimitHeaders(error.rateLimit) : undefined;
      return loginErrorResponse(error.status, error.code, error.message, requestId, headers);
    }

    logSecurityEvent('error', 'UNHANDLED_LOGIN_ROUTE_ERROR', {
      requestId,
      errorName: error instanceof Error ? error.name : 'UnknownError',
    });
    return loginErrorResponse(
      500,
      'AUTHENTICATION_FAILED',
      'Unable to process passkey sign-in right now. Please try again.',
      requestId,
    );
  }
}
