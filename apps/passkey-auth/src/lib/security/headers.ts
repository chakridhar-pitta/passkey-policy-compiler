import crypto from 'node:crypto';

export interface SecurityHeaderOptions {
  nonce: string;
  isProductionHttps: boolean;
  isDev?: boolean;
  noStore?: boolean;
}

export function generateCspNonce(): string {
  return crypto.randomBytes(16).toString('base64');
}

export function buildContentSecurityPolicy(opts: SecurityHeaderOptions): string {
  const scriptSrcParts = ["'self'", `'nonce-${opts.nonce}'`, "'strict-dynamic'"];
  if (opts.isDev) {
    scriptSrcParts.push("'unsafe-eval'");
  }

  const directives = [
    "default-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    `script-src ${scriptSrcParts.join(' ')}`,
  ];

  if (opts.isProductionHttps) {
    directives.push('upgrade-insecure-requests');
  }

  return directives.join('; ');
}

export function buildSecurityHeaders(opts: SecurityHeaderOptions): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Security-Policy': buildContentSecurityPolicy(opts),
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
