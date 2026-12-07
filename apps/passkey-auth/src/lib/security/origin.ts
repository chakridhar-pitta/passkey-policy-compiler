import crypto from 'node:crypto';
import { parseAllowedOrigins, type AppEnv } from '../../env.ts';

export class OriginForbiddenError extends Error {
  constructor(message = 'Request origin is not permitted.') {
    super(message);
    this.name = 'OriginForbiddenError';
  }
}

/**
 * Enforces exact origin allowlist and Fetch Metadata CSRF checks on state-changing requests.
 * Rejects missing Origin unless same-origin Fetch Metadata or matching exact Referer origin is present.
 * Never derives expected origin from untrusted Host or X-Forwarded-Host headers.
 */
export function assertValidOrigin(
  request: Request,
  env: Pick<AppEnv, 'AUTH_ORIGIN' | 'AUTH_ALLOWED_ORIGINS'>,
): void {
  const allowedOrigins = parseAllowedOrigins(env.AUTH_ORIGIN, env.AUTH_ALLOWED_ORIGINS);
  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase() ?? null;

  if (secFetchSite === 'cross-site') {
    throw new OriginForbiddenError();
  }

  const origin = request.headers.get('origin');
  if (origin !== null) {
    if (!allowedOrigins.includes(origin)) {
      throw new OriginForbiddenError();
    }
    return;
  }

  // Reject same-site requests lacking an explicit Origin header on state changes.
  if (secFetchSite === 'same-site') {
    throw new OriginForbiddenError();
  }

  const referer = request.headers.get('referer');
  if (referer !== null) {
    try {
      const refOrigin = new URL(referer).origin;
      if (allowedOrigins.includes(refOrigin)) {
        return;
      }
    } catch {
      throw new OriginForbiddenError();
    }
    throw new OriginForbiddenError();
  }

  if (secFetchSite === 'same-origin') {
    return;
  }

  throw new OriginForbiddenError();
}

/**
 * Extracts a best-effort client IP respecting TRUSTED_PROXY_COUNT without trusting arbitrary headers.
 */
export function extractClientIp(request: Request, trustedProxyCount: number): string {
  if (trustedProxyCount > 0) {
    const forwardedFor = request.headers.get('x-forwarded-for');
    if (forwardedFor) {
      const parts = forwardedFor
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
      if (parts.length > 0) {
        const index = Math.max(0, parts.length - trustedProxyCount);
        return parts[index] ?? '0.0.0.0';
      }
    }
  }

  const realIp = request.headers.get('x-real-ip')?.trim();
  return realIp && realIp.length > 0 ? realIp : '0.0.0.0';
}

/**
 * Pseudonymizes client IP addresses with HMAC-SHA256 so raw IPs are never stored in audit logs.
 */
export function hashClientIp(ip: string, auditHashKey: string): string {
  return crypto.createHmac('sha256', auditHashKey).update(ip).digest('hex');
}
