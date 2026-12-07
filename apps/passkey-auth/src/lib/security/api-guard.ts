import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getEnv, type AppEnv } from '../../env.ts';
import {
  AccountSecurityError,
  type AccountSecurityServiceDeps,
  type SecurityRequestContext,
} from '../account/account-security-service.ts';
import type { AuthenticatedActor } from '../account/account-security-types.ts';
import { drizzleAccountSecurityRepository } from '../account/drizzle-account-security-repo.ts';
import { buildRateLimitHeaders, drizzleRateLimitStore } from '../rate-limit/limiter.ts';
import { drizzleSessionRepository } from '../session/drizzle-session-repo.ts';
import {
  buildClearSessionCookieHeader,
  extractSessionTokenFromRequest,
} from '../session/session-cookie.ts';
import { resolveAuthenticatedSession } from '../session/session-service.ts';
import { logSecurityEvent } from './logger.ts';
import {
  assertValidOrigin,
  extractClientIp,
  hashClientIp,
  OriginForbiddenError,
} from './origin.ts';

function errorJson(
  status: number,
  code: string,
  message: string,
  requestId: string,
  extraHeaders?: Record<string, string>,
): NextResponse {
  return NextResponse.json(
    {
      error: {
        code,
        message,
        requestId,
      },
    },
    {
      status,
      ...(extraHeaders && Object.keys(extraHeaders).length > 0 ? { headers: extraHeaders } : {}),
    },
  );
}

async function readJsonPayload(
  request: Request,
  options: { allowEmptyBody: boolean },
  requestId: string,
): Promise<{ ok: true; body: unknown } | { ok: false; response: NextResponse }> {
  const textBody = await request.text();
  if (textBody.trim().length === 0) {
    if (options.allowEmptyBody) {
      return { ok: true, body: {} };
    }
    return {
      ok: false,
      response: errorJson(400, 'MALFORMED_JSON', 'Request body must be valid JSON.', requestId),
    };
  }

  const contentType = request.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    return {
      ok: false,
      response: errorJson(
        400,
        'INVALID_CONTENT_TYPE',
        'Requests must use application/json.',
        requestId,
      ),
    };
  }

  try {
    return { ok: true, body: JSON.parse(textBody) as unknown };
  } catch {
    return {
      ok: false,
      response: errorJson(400, 'MALFORMED_JSON', 'Request body must be valid JSON.', requestId),
    };
  }
}

function buildSecurityContext(
  request: Request,
  env: AppEnv,
  requestId: string,
): SecurityRequestContext {
  const ip = extractClientIp(request, env.TRUSTED_PROXY_COUNT);
  return {
    requestId,
    ipHmac: hashClientIp(ip, env.AUDIT_HASH_KEY),
    userAgent: request.headers.get('user-agent') ?? 'unknown',
  };
}

function handleCaughtSecurityError(
  error: unknown,
  requestId: string,
  pathHint?: string,
): NextResponse {
  if (error instanceof AccountSecurityError) {
    const headers = error.rateLimit ? buildRateLimitHeaders(error.rateLimit) : undefined;
    return errorJson(error.status, error.code, error.message, requestId, headers);
  }
  logSecurityEvent('error', 'UNHANDLED_SECURITY_ROUTE_ERROR', {
    requestId,
    ...(pathHint ? { path: pathHint } : {}),
    errorName: error instanceof Error ? error.name : 'UnknownError',
  });
  return errorJson(
    500,
    'SECURITY_OPERATION_FAILED',
    'Unable to process this security request right now. Please try again.',
    requestId,
  );
}

export interface SecurityRouteResult<T> {
  body: T;
  status: number;
  setCookieHeader?: string;
  rateLimitHeaders?: Record<string, string>;
}

/**
 * Shared guard for authenticated account-security endpoints (GET, POST, PATCH, DELETE).
 * Enforces exact origin/CSRF checks on mutations, validates the opaque HttpOnly session,
 * refreshes session cookies (or applies rotated step-up cookies), and catches errors safely.
 */
export async function handleAuthenticatedSecurityRoute<T>(
  request: Request,
  options: { parseBody: 'none' | 'optional' | 'required' },
  handler: (input: {
    actor: AuthenticatedActor;
    rawBody: unknown;
    ctx: SecurityRequestContext;
    deps: AccountSecurityServiceDeps;
  }) => Promise<SecurityRouteResult<T>>,
): Promise<NextResponse> {
  const requestId = crypto.randomUUID();

  let env: AppEnv;
  try {
    env = getEnv();
  } catch {
    return errorJson(
      503,
      'SERVICE_UNAVAILABLE',
      'Account security service is temporarily unavailable.',
      requestId,
    );
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    try {
      assertValidOrigin(request, env);
    } catch (error) {
      if (error instanceof OriginForbiddenError) {
        logSecurityEvent('warn', 'ORIGIN_FORBIDDEN', {
          requestId,
          method: request.method,
          path: new URL(request.url).pathname,
        });
        return errorJson(403, 'ORIGIN_FORBIDDEN', 'Request origin is not permitted.', requestId);
      }
      throw error;
    }
  }

  const resolved = await resolveAuthenticatedSession(
    { repo: drizzleSessionRepository, env },
    request,
  );
  if (!resolved) {
    const response = errorJson(401, 'UNAUTHENTICATED', 'Authentication required.', requestId);
    if (extractSessionTokenFromRequest(request, env)) {
      response.headers.set('Set-Cookie', buildClearSessionCookieHeader(env));
    }
    return response;
  }

  let rawBody: unknown = {};
  if (options.parseBody !== 'none') {
    const parsed = await readJsonPayload(
      request,
      { allowEmptyBody: options.parseBody === 'optional' },
      requestId,
    );
    if (!parsed.ok) {
      return parsed.response;
    }
    rawBody = parsed.body;
  }

  const actor: AuthenticatedActor = {
    userId: resolved.user.id,
    email: resolved.user.email,
    displayName: resolved.user.displayName,
    sessionId: resolved.session.id,
    authTime: new Date(resolved.session.authTime),
  };
  const ctx = buildSecurityContext(request, env, requestId);
  const deps: AccountSecurityServiceDeps = {
    repo: drizzleAccountSecurityRepository,
    rateLimiter: drizzleRateLimitStore,
    env,
  };

  try {
    const result = await handler({ actor, rawBody, ctx, deps });
    const response = NextResponse.json(result.body, {
      status: result.status,
      ...(result.rateLimitHeaders ? { headers: result.rateLimitHeaders } : {}),
    });
    response.headers.set('Set-Cookie', result.setCookieHeader ?? resolved.setCookieHeader);
    return response;
  } catch (error) {
    return handleCaughtSecurityError(error, requestId);
  }
}

/**
 * Shared guard for public recovery POST endpoints (exact origin, JSON, rate-limited errors).
 */
export async function handlePublicSecurityPost<T>(
  request: Request,
  handler: (input: {
    rawBody: unknown;
    ctx: SecurityRequestContext;
    deps: AccountSecurityServiceDeps;
  }) => Promise<SecurityRouteResult<T>>,
): Promise<NextResponse> {
  const requestId = crypto.randomUUID();

  let env: AppEnv;
  try {
    env = getEnv();
  } catch {
    return errorJson(
      503,
      'SERVICE_UNAVAILABLE',
      'Account recovery service is temporarily unavailable.',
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
      return errorJson(403, 'ORIGIN_FORBIDDEN', 'Request origin is not permitted.', requestId);
    }
    throw error;
  }

  const parsed = await readJsonPayload(request, { allowEmptyBody: false }, requestId);
  if (!parsed.ok) {
    return parsed.response;
  }

  const ctx = buildSecurityContext(request, env, requestId);
  const deps: AccountSecurityServiceDeps = {
    repo: drizzleAccountSecurityRepository,
    rateLimiter: drizzleRateLimitStore,
    env,
  };

  try {
    const result = await handler({ rawBody: parsed.body, ctx, deps });
    const response = NextResponse.json(result.body, {
      status: result.status,
      ...(result.rateLimitHeaders ? { headers: result.rateLimitHeaders } : {}),
    });
    if (result.setCookieHeader) {
      response.headers.set('Set-Cookie', result.setCookieHeader);
    }
    return response;
  } catch (error) {
    return handleCaughtSecurityError(error, requestId);
  }
}
