import crypto from 'node:crypto';
import { cookies, headers } from 'next/headers';
import { NextResponse } from 'next/server';
import {
  type AppRole,
  type AuthorizationContext,
  AuthSessionError,
  assertValidSameOriginCsrf,
  buildClearSessionCookieHeader,
  buildSignInRedirectLocation,
  parseSessionCookieFromRequest,
  requireAuthenticatedUser,
  requireRole,
  SESSION_COOKIE_NAME,
  type SessionConfig,
} from '@passkey-auth/auth-session';
import {
  compilerSessionStore,
  getUserDisplayName,
  postgresCompilerRepository,
} from '../../db/session-store.ts';
import { getCompilerEnv, parseAllowedOrigins } from '../../env.ts';
import { CompilerServiceError, type CompilerServiceDeps } from '../compiler/compiler-service.ts';
import { logCompilerSecurityEvent } from '../security/logger.ts';
import { buildRateLimitHeaders, type CompilerRateLimitResult } from '../security/rate-limit.ts';

export function buildAuthSessionConfig(): SessionConfig {
  const env = getCompilerEnv();
  return {
    nodeEnv: env.NODE_ENV,
    authOrigin: env.AUTH_ORIGIN,
    allowedOrigins: parseAllowedOrigins(env.AUTH_ORIGIN, env.AUTH_ALLOWED_ORIGINS),
    sessionIdleTtlSeconds: env.SESSION_IDLE_TTL_SECONDS,
    sessionAbsoluteTtlSeconds: env.SESSION_ABSOLUTE_TTL_SECONDS,
    recentPasskeyMaxAgeSeconds: env.RECENT_PASSKEY_MAX_AGE_SECONDS,
  };
}

export function buildCompilerServiceDeps(): CompilerServiceDeps {
  const env = getCompilerEnv();
  return {
    repo: postgresCompilerRepository,
    ...(env.COMPILER_STORAGE_DIR ? { storageDir: env.COMPILER_STORAGE_DIR } : {}),
    ...(env.COMPILER_BIN_PATH ? { compilerBinPath: env.COMPILER_BIN_PATH } : {}),
    ...(env.COMPILER_DATA_DIR ? { compilerDataDir: env.COMPILER_DATA_DIR } : {}),
    artifactSigningSecret: env.ARTIFACT_SIGNING_SECRET,
    recentPasskeyMaxAgeSeconds: env.RECENT_PASSKEY_MAX_AGE_SECONDS,
  };
}

export async function buildRequestFromNextHeaders(): Promise<Request> {
  const env = getCompilerEnv();
  const cookieStore = await cookies();
  const headerStore = await headers();
  const cookieToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  const reqHeaders = new Headers();
  if (cookieToken !== undefined) {
    reqHeaders.set('cookie', `${SESSION_COOKIE_NAME}=${cookieToken}`);
  }
  const forwardedHost = headerStore.get('host');
  if (forwardedHost) {
    reqHeaders.set('x-forwarded-host', forwardedHost);
  }
  return new Request(`${env.AUTH_ORIGIN}/compiler`, { headers: reqHeaders });
}

export type PageAccessResult =
  | {
      readonly status: 'authorized';
      readonly auth: AuthorizationContext;
      readonly displayName: string;
      readonly requestId: string;
    }
  | {
      readonly status: 'redirect';
      readonly location: string;
      readonly requestId: string;
    }
  | {
      readonly status: 'forbidden';
      readonly auth: AuthorizationContext;
      readonly displayName: string;
      readonly requestId: string;
    };

function resolveSafeRequestId(raw: string | null): string {
  if (raw && /^[A-Za-z0-9_-]{8,64}$/.test(raw.trim())) {
    return raw.trim();
  }
  return crypto.randomUUID();
}

/**
 * Resolves authenticated user + role authorization strictly server-side for App Router pages.
 * Always calls `validateServerSession()` / `requireAuthenticatedUser()` semantics against PostgreSQL.
 */
export async function resolveCompilerPageAccess(
  requestedPath: string,
  allowedRoles: readonly AppRole[] = ['user', 'admin'],
): Promise<PageAccessResult> {
  const config = buildAuthSessionConfig();
  const headerStore = await headers();
  const requestId = resolveSafeRequestId(headerStore.get('x-request-id'));
  const req = await buildRequestFromNextHeaders();

  let auth: AuthorizationContext;
  try {
    auth = await requireAuthenticatedUser(req, {
      store: compilerSessionStore,
      config,
    });
  } catch (error) {
    const reasonCode = error instanceof AuthSessionError ? error.code : 'SESSION_VALIDATION_FAILED';
    await postgresCompilerRepository
      .recordAuditEvent({
        eventType:
          reasonCode === 'SESSION_EXPIRED'
            ? 'SESSION_EXPIRED_OR_REJECTED'
            : 'WORKSPACE_ACCESS_DENIED',
        outcome: 'blocked',
        requestId,
        reasonCode,
      })
      .catch(() => {});
    logCompilerSecurityEvent('warn', 'compiler.page.access_denied', {
      requestId,
      path: requestedPath,
      reasonCode,
    });
    return {
      status: 'redirect',
      location: buildSignInRedirectLocation(requestedPath),
      requestId,
    };
  }

  const displayName = (await getUserDisplayName(auth.userId)) ?? 'Authenticated User';

  try {
    requireRole(auth, allowedRoles);
  } catch {
    await postgresCompilerRepository
      .recordAuditEvent({
        actorUserId: auth.userId,
        eventType: 'WORKSPACE_ACCESS_DENIED',
        outcome: 'blocked',
        requestId,
        reasonCode: 'INSUFFICIENT_ROLE',
      })
      .catch(() => {});
    logCompilerSecurityEvent('warn', 'compiler.page.role_denied', {
      requestId,
      actorUserId: auth.userId,
      path: requestedPath,
      reasonCode: 'INSUFFICIENT_ROLE',
    });
    return {
      status: 'forbidden',
      auth,
      displayName,
      requestId,
    };
  }

  await postgresCompilerRepository
    .recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'WORKSPACE_ACCESSED',
      outcome: 'success',
      requestId,
      reasonCode: requestedPath === '/compiler/admin' ? 'ADMIN_VIEW' : 'WORKSPACE_VIEW',
    })
    .catch(() => {});

  return {
    status: 'authorized',
    auth,
    displayName,
    requestId,
  };
}

function apiErrorResponse(
  status: number,
  code: string,
  message: string,
  requestId: string,
  clearCookieHeader?: string,
  rateLimit?: CompilerRateLimitResult,
): NextResponse {
  const response = NextResponse.json(
    {
      error: {
        code,
        message,
        requestId,
      },
    },
    {
      status,
      headers: {
        'Cache-Control': 'no-store, no-cache, must-revalidate, private',
        'X-Request-Id': requestId,
        ...(rateLimit ? buildRateLimitHeaders(rateLimit) : {}),
      },
    },
  );
  if (clearCookieHeader) {
    response.headers.set('Set-Cookie', clearCookieHeader);
  }
  return response;
}

/**
 * Wraps protected `/compiler/api/*` endpoints with CSRF origin validation,
 * `requireAuthenticatedUser()`, role checks, structured logging, correlation IDs,
 * and safe error envelopes.
 */
export async function handleProtectedCompilerApi(
  request: Request,
  options: {
    allowedRoles: readonly AppRole[];
    parseBody: 'none' | 'optional' | 'required';
  },
  handler: (input: {
    auth: AuthorizationContext;
    rawBody: unknown;
    requestId: string;
    deps: CompilerServiceDeps;
    config: SessionConfig;
  }) => Promise<NextResponse>,
): Promise<NextResponse> {
  const requestId = resolveSafeRequestId(request.headers.get('x-request-id'));
  let config: SessionConfig;
  let deps: CompilerServiceDeps;

  try {
    config = buildAuthSessionConfig();
    deps = buildCompilerServiceDeps();
  } catch {
    logCompilerSecurityEvent('error', 'compiler.api.config_unavailable', { requestId });
    return apiErrorResponse(
      503,
      'SERVICE_UNAVAILABLE',
      'Compiler workspace service is temporarily unavailable.',
      requestId,
    );
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    try {
      assertValidSameOriginCsrf(request, config, {
        requireJsonContentType: options.parseBody === 'required',
      });
    } catch (error) {
      if (error instanceof AuthSessionError) {
        await deps.repo
          .recordAuditEvent({
            eventType: 'CSRF_ORIGIN_BLOCKED',
            outcome: 'blocked',
            requestId,
            reasonCode: error.code,
          })
          .catch(() => {});
        logCompilerSecurityEvent('warn', 'compiler.api.csrf_blocked', {
          requestId,
          reasonCode: error.code,
        });
        return apiErrorResponse(error.status, error.code, error.message, requestId);
      }
      throw error;
    }
  }

  let auth: AuthorizationContext;
  try {
    auth = await requireAuthenticatedUser(request, {
      store: compilerSessionStore,
      config,
    });
    requireRole(auth, options.allowedRoles);
  } catch (error) {
    if (error instanceof AuthSessionError) {
      const parsedCookie = parseSessionCookieFromRequest(request);
      const clearHeader =
        error.status === 401 && parsedCookie.status !== 'missing'
          ? buildClearSessionCookieHeader(config)
          : undefined;
      await deps.repo
        .recordAuditEvent({
          eventType:
            error.code === 'SESSION_EXPIRED' || error.status === 401
              ? 'SESSION_EXPIRED_OR_REJECTED'
              : 'WORKSPACE_ACCESS_DENIED',
          outcome: 'blocked',
          requestId,
          reasonCode: error.code,
        })
        .catch(() => {});
      logCompilerSecurityEvent('warn', 'compiler.api.auth_rejected', {
        requestId,
        status: error.status,
        reasonCode: error.code,
      });
      return apiErrorResponse(error.status, error.code, error.message, requestId, clearHeader);
    }
    return apiErrorResponse(401, 'UNAUTHENTICATED', 'Authentication required.', requestId);
  }

  let rawBody: unknown = {};
  if (options.parseBody !== 'none') {
    const text = await request.text();
    if (text.trim().length > 0) {
      const contentType = request.headers.get('content-type') ?? '';
      if (!contentType.toLowerCase().includes('application/json')) {
        await deps.repo
          .recordAuditEvent({
            actorUserId: auth.userId,
            eventType: 'SUSPICIOUS_INPUT_BLOCKED',
            outcome: 'blocked',
            requestId,
            reasonCode: 'INVALID_CONTENT_TYPE',
          })
          .catch(() => {});
        return apiErrorResponse(
          400,
          'INVALID_CONTENT_TYPE',
          'Requests must use application/json.',
          requestId,
        );
      }
      try {
        rawBody = JSON.parse(text) as unknown;
      } catch {
        await deps.repo
          .recordAuditEvent({
            actorUserId: auth.userId,
            eventType: 'SUSPICIOUS_INPUT_BLOCKED',
            outcome: 'blocked',
            requestId,
            reasonCode: 'MALFORMED_JSON',
          })
          .catch(() => {});
        return apiErrorResponse(
          400,
          'MALFORMED_JSON',
          'Request body must be valid JSON.',
          requestId,
        );
      }
    } else if (options.parseBody === 'required') {
      return apiErrorResponse(400, 'MALFORMED_JSON', 'Request body must be valid JSON.', requestId);
    }
  }

  try {
    const res = await handler({ auth, rawBody, requestId, deps, config });
    if (!res.headers.has('Cache-Control')) {
      res.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    }
    res.headers.set('X-Request-Id', requestId);
    return res;
  } catch (error) {
    if (error instanceof AuthSessionError) {
      return apiErrorResponse(error.status, error.code, error.message, requestId);
    }
    if (error instanceof CompilerServiceError) {
      return apiErrorResponse(
        error.status,
        error.code,
        error.message,
        requestId,
        undefined,
        error.rateLimit,
      );
    }
    logCompilerSecurityEvent('error', 'compiler.api.internal_error', {
      requestId,
      actorUserId: auth.userId,
      errorMessage: error instanceof Error ? error.message : 'Unknown error',
    });
    return apiErrorResponse(
      500,
      'COMPILER_INTERNAL_ERROR',
      'Unable to complete compiler request safely right now.',
      requestId,
    );
  }
}
