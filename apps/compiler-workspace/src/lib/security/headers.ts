import crypto from 'node:crypto';

export interface CompilerSecurityHeaderOptions {
  nonce: string;
  isProductionHttps: boolean;
  isDev?: boolean;
  noStore?: boolean;
}

export function generateCspNonce(): string {
  return crypto.randomBytes(16).toString('base64');
}

export function isOriginAllowed(origin: string, allowedOrigins: readonly string[]): boolean {
  return allowedOrigins.includes(origin);
}

/**
 * Strict non-wildcard CORS header builder.
 * Never emits `Access-Control-Allow-Origin: *` or reflects arbitrary origins.
 */
export function buildCorsHeaders(
  requestOrigin: string | null | undefined,
  allowedOrigins: readonly string[],
): Record<string, string> {
  const headers: Record<string, string> = {
    Vary: 'Origin',
  };

  if (requestOrigin && isOriginAllowed(requestOrigin, allowedOrigins)) {
    headers['Access-Control-Allow-Origin'] = requestOrigin;
    headers['Access-Control-Allow-Credentials'] = 'true';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Request-Id';
    headers['Access-Control-Expose-Headers'] =
      'X-Request-Id, X-Artifact-SHA256, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After';
    headers['Access-Control-Max-Age'] = '600';
  }

  return headers;
}

export function buildSecurityHeaders(opts: CompilerSecurityHeaderOptions): Record<string, string> {
  const scriptSrc = ["'self'", `'nonce-${opts.nonce}'`, "'strict-dynamic'"];
  if (opts.isDev) {
    scriptSrc.push("'unsafe-eval'");
  }

  const csp = [
    "default-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    `script-src ${scriptSrc.join(' ')}`,
    ...(opts.isProductionHttps ? ['upgrade-insecure-requests'] : []),
  ].join('; ');

  const headers: Record<string, string> = {
    'Content-Security-Policy': csp,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'X-DNS-Prefetch-Control': 'off',
  };

  if (opts.isProductionHttps) {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }

  if (opts.noStore) {
    headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private';
    headers['Pragma'] = 'no-cache';
  }

  return headers;
}
