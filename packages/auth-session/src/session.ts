import {
  buildSessionSetCookieHeader,
  hashSessionToken,
  parseSessionCookieFromRequest,
} from './cookie.ts';
import { buildSignInRedirectLocation } from './redirect.ts';
import { assertServerRuntime } from './server-only.ts';
import {
  type AppRole,
  type AuthorizationContext,
  AuthSessionError,
  isValidAppRole,
  type SessionConfig,
  type SessionValidationStore,
} from './types.ts';

export const DEFAULT_RECENT_PASSKEY_MAX_AGE_SECONDS = 300;
const CLOCK_SKEW_TOLERANCE_MS = 60_000;

export interface ValidateSessionDeps {
  readonly store: SessionValidationStore;
  readonly config: SessionConfig;
  readonly now?: Date;
}

export type ServerSessionValidationResult =
  | {
      readonly ok: true;
      readonly context: AuthorizationContext;
      readonly setCookieHeader: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | 'UNAUTHENTICATED'
        | 'SESSION_EXPIRED'
        | 'SESSION_REVOKED'
        | 'MALFORMED_COOKIE'
        | 'UNKNOWN_ROLE_DENIED';
      readonly message: string;
      readonly shouldClearCookie: boolean;
    };

/**
 * Validates the opaque `__Host-session` cookie against server-side state,
 * enforces expiry/revocation/role validity, and returns a typed minimal authorization context.
 */
export async function validateServerSession(
  request: Request,
  deps: ValidateSessionDeps,
): Promise<ServerSessionValidationResult> {
  assertServerRuntime();

  const now = deps.now ?? new Date();
  const parsedCookie = parseSessionCookieFromRequest(request);

  if (parsedCookie.status === 'missing') {
    return {
      ok: false,
      code: 'UNAUTHENTICATED',
      message: 'Authentication required.',
      shouldClearCookie: false,
    };
  }

  if (parsedCookie.status === 'malformed') {
    return {
      ok: false,
      code: 'MALFORMED_COOKIE',
      message: 'Session cookie is malformed.',
      shouldClearCookie: true,
    };
  }

  const tokenHash = hashSessionToken(parsedCookie.token);
  const record = await deps.store.findSessionByTokenHash(tokenHash);

  if (!record) {
    return {
      ok: false,
      code: 'UNAUTHENTICATED',
      message: 'Authentication required.',
      shouldClearCookie: true,
    };
  }

  if (record.revokedAt !== null || record.userStatus !== 'active') {
    return {
      ok: false,
      code: 'SESSION_REVOKED',
      message: 'Session has been revoked or account is inactive.',
      shouldClearCookie: true,
    };
  }

  const nowMs = now.getTime();
  if (record.expiresAt.getTime() <= nowMs || record.absoluteExpiresAt.getTime() <= nowMs) {
    return {
      ok: false,
      code: 'SESSION_EXPIRED',
      message: 'Session has expired.',
      shouldClearCookie: true,
    };
  }

  // Default-deny policy: any missing or unrecognized role is rejected cleanly.
  if (!isValidAppRole(record.role)) {
    return {
      ok: false,
      code: 'UNKNOWN_ROLE_DENIED',
      message: 'Account role is missing or unauthorized.',
      shouldClearCookie: true,
    };
  }

  const nextIdleMs = Math.min(
    nowMs + deps.config.sessionIdleTtlSeconds * 1000,
    record.absoluteExpiresAt.getTime(),
  );
  const nextExpiresAt = new Date(nextIdleMs);
  await deps.store.touchSession(record.sessionId, now, nextExpiresAt);

  const maxAgeSeconds = Math.max(1, Math.floor((nextIdleMs - nowMs) / 1000));
  const setCookieHeader = buildSessionSetCookieHeader(parsedCookie.token, maxAgeSeconds, deps.config);

  const context: AuthorizationContext = {
    userId: record.userId,
    role: record.role,
    sessionId: record.sessionId,
    authTime: record.authTime,
    expiresAt: nextExpiresAt,
    absoluteExpiresAt: record.absoluteExpiresAt,
  };

  return {
    ok: true,
    context,
    setCookieHeader,
  };
}

/**
 * Requires an active server-side session for the incoming request.
 * Throws `AuthSessionError` (401) if missing, malformed, expired, revoked, or role-invalid.
 */
export async function requireAuthenticatedUser(
  request: Request,
  deps: ValidateSessionDeps,
): Promise<AuthorizationContext> {
  assertServerRuntime();

  const result = await validateServerSession(request, deps);
  if (!result.ok) {
    const mappedCode = result.code === 'UNKNOWN_ROLE_DENIED' ? 'UNKNOWN_ROLE_DENIED' : result.code;
    throw new AuthSessionError(401, mappedCode, result.message);
  }
  return result.context;
}

/**
 * Enforces role-based access control using strict allowlist matching and default-deny semantics.
 * Unknown, empty, or missing roles are always denied (`403 FORBIDDEN`).
 */
export function requireRole(
  context: AuthorizationContext,
  allowedRoles: readonly AppRole[],
): AuthorizationContext;
export function requireRole(
  request: Request,
  allowedRoles: readonly AppRole[],
  deps: ValidateSessionDeps,
): Promise<AuthorizationContext>;
export function requireRole(
  target: AuthorizationContext | Request,
  allowedRoles: readonly AppRole[],
  deps?: ValidateSessionDeps,
): AuthorizationContext | Promise<AuthorizationContext> {
  assertServerRuntime();

  const enforce = (ctx: AuthorizationContext): AuthorizationContext => {
    if (!isValidAppRole(ctx.role) || allowedRoles.length === 0 || !allowedRoles.includes(ctx.role)) {
      throw new AuthSessionError(
        403,
        'FORBIDDEN',
        'You do not have permission to perform this action.',
      );
    }
    return ctx;
  };

  if (target instanceof Request) {
    if (!deps) {
      throw new Error('ValidateSessionDeps is required when passing a Request to requireRole.');
    }
    return requireAuthenticatedUser(target, deps).then(enforce);
  }

  return enforce(target);
}

/**
 * Enforces recent user-verified passkey authentication (`authTime` within configured freshness window).
 * Rejects stale sessions with `403 STEP_UP_REQUIRED` so caller can trigger fresh passkey verification under `/auth/*`.
 */
export function requireRecentPasskeyVerification(
  context: AuthorizationContext,
  maxAgeSeconds?: number,
  now?: Date,
): AuthorizationContext;
export function requireRecentPasskeyVerification(
  request: Request,
  deps: ValidateSessionDeps,
  maxAgeSeconds?: number,
): Promise<AuthorizationContext>;
export function requireRecentPasskeyVerification(
  target: AuthorizationContext | Request,
  secondArg?: number | ValidateSessionDeps,
  thirdArg?: Date | number,
): AuthorizationContext | Promise<AuthorizationContext> {
  assertServerRuntime();

  const enforceFreshness = (
    ctx: AuthorizationContext,
    maxAgeSec: number,
    refNow: Date,
  ): AuthorizationContext => {
    const ageMs = refNow.getTime() - ctx.authTime.getTime();
    if (ageMs < -CLOCK_SKEW_TOLERANCE_MS || ageMs > maxAgeSec * 1000) {
      throw new AuthSessionError(
        403,
        'STEP_UP_REQUIRED',
        'Fresh passkey verification is required before completing this action.',
      );
    }
    return ctx;
  };

  if (target instanceof Request) {
    if (!secondArg || typeof secondArg === 'number') {
      throw new Error(
        'ValidateSessionDeps is required when passing a Request to requireRecentPasskeyVerification.',
      );
    }
    const deps = secondArg;
    const maxAgeSec =
      typeof thirdArg === 'number'
        ? thirdArg
        : (deps.config.recentPasskeyMaxAgeSeconds ?? DEFAULT_RECENT_PASSKEY_MAX_AGE_SECONDS);
    return requireAuthenticatedUser(target, deps).then((ctx) =>
      enforceFreshness(ctx, maxAgeSec, deps.now ?? new Date()),
    );
  }

  const maxAgeSec =
    typeof secondArg === 'number' ? secondArg : DEFAULT_RECENT_PASSKEY_MAX_AGE_SECONDS;
  const refNow = thirdArg instanceof Date ? thirdArg : new Date();
  return enforceFreshness(target, maxAgeSec, refNow);
}

export type CompilerRouteGuardOutcome =
  | {
      readonly allowed: true;
      readonly auth: AuthorizationContext;
      readonly setCookieHeader: string;
    }
  | {
      readonly allowed: false;
      readonly action: 'redirect';
      readonly redirectLocation: string;
      readonly reason: string;
    }
  | {
      readonly allowed: false;
      readonly action: 'forbidden';
      readonly status: 403;
      readonly code: 'FORBIDDEN';
    };

/**
 * Evaluates `/compiler/*` page access: redirects anonymous/expired/revoked/malformed callers
 * cleanly to `/auth/sign-in` (with open-redirect-safe returnTo), and returns 403 if role is denied.
 */
export async function guardCompilerRoute(
  request: Request,
  deps: ValidateSessionDeps,
  allowedRoles: readonly AppRole[] = ['user', 'admin'],
  requestedPath?: string,
): Promise<CompilerRouteGuardOutcome> {
  assertServerRuntime();

  const validation = await validateServerSession(request, deps);
  if (!validation.ok) {
    const targetPath = requestedPath ?? new URL(request.url).pathname + new URL(request.url).search;
    return {
      allowed: false,
      action: 'redirect',
      redirectLocation: buildSignInRedirectLocation(targetPath),
      reason: validation.code,
    };
  }

  if (!allowedRoles.includes(validation.context.role)) {
    return {
      allowed: false,
      action: 'forbidden',
      status: 403,
      code: 'FORBIDDEN',
    };
  }

  return {
    allowed: true,
    auth: validation.context,
    setCookieHeader: validation.setCookieHeader,
  };
}
