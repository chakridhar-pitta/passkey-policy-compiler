import { assertServerRuntime } from './server-only.ts';
import { AuthSessionError, type SessionConfig } from './types.ts';

const SAFE_IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export interface CsrfValidationOptions {
  readonly requireJsonContentType?: boolean;
}

/**
 * Enforces exact public origin, Fetch Metadata, and content-type CSRF protections
 * on cookie-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`).
 * Never derives expected origin from untrusted `Host` or `X-Forwarded-Host` headers.
 */
export function assertValidSameOriginCsrf(
  request: Request,
  config: Pick<SessionConfig, 'authOrigin' | 'allowedOrigins'>,
  options: CsrfValidationOptions = {},
): void {
  assertServerRuntime();

  const method = request.method.toUpperCase();
  if (SAFE_IDEMPOTENT_METHODS.has(method)) {
    return;
  }

  const allowedOrigins = config.allowedOrigins?.length
    ? Array.from(new Set(config.allowedOrigins))
    : [config.authOrigin];

  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase() ?? null;
  if (secFetchSite === 'cross-site') {
    throw new AuthSessionError(403, 'ORIGIN_FORBIDDEN', 'Cross-site requests are not permitted.');
  }

  if (options.requireJsonContentType) {
    const contentType = request.headers.get('content-type') ?? '';
    if (!contentType.toLowerCase().includes('application/json')) {
      throw new AuthSessionError(
        400,
        'INVALID_CONTENT_TYPE',
        'State-changing requests must use application/json.',
      );
    }
  }

  const origin = request.headers.get('origin');
  if (origin !== null) {
    if (!allowedOrigins.includes(origin)) {
      throw new AuthSessionError(
        403,
        'ORIGIN_FORBIDDEN',
        'Request origin is not permitted.',
      );
    }
    return;
  }

  if (secFetchSite === 'same-site') {
    throw new AuthSessionError(
      403,
      'ORIGIN_FORBIDDEN',
      'Request origin is required for same-site mutations.',
    );
  }

  const referer = request.headers.get('referer');
  if (referer !== null) {
    let refOrigin: string;
    try {
      refOrigin = new URL(referer).origin;
    } catch {
      throw new AuthSessionError(403, 'ORIGIN_FORBIDDEN', 'Request referer is invalid.');
    }
    if (!allowedOrigins.includes(refOrigin)) {
      throw new AuthSessionError(403, 'ORIGIN_FORBIDDEN', 'Request referer is not permitted.');
    }
    return;
  }

  if (secFetchSite === 'same-origin') {
    return;
  }

  throw new AuthSessionError(403, 'ORIGIN_FORBIDDEN', 'Missing request origin verification.');
}
