import crypto from 'node:crypto';
import { NextResponse, type NextRequest } from 'next/server';
import { getCompilerEnv, parseAllowedOrigins } from './env.ts';
import {
  buildCorsHeaders,
  buildSecurityHeaders,
  generateCspNonce,
  isOriginAllowed,
} from './lib/security/headers.ts';
import { logCompilerSecurityEvent } from './lib/security/logger.ts';

const SAFE_REQUEST_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;

export function resolveRequestId(rawHeader: string | null): string {
  if (rawHeader && SAFE_REQUEST_ID_REGEX.test(rawHeader.trim())) {
    return rawHeader.trim();
  }
  return crypto.randomUUID();
}

/**
 * Enforces strict nonce-based CSP, production HSTS, clickjacking protection,
 * strict non-wildcard CORS, correlation IDs (`X-Request-Id`), and no-store caching
 * across all `/compiler` pages and `/compiler/api/*` endpoints.
 */
export function proxy(request: NextRequest): NextResponse {
  const nonce = generateCspNonce();
  const requestId = resolveRequestId(request.headers.get('x-request-id'));
  let isProductionHttps = false;
  let isDev = process.env.NODE_ENV === 'development';
  let allowedOrigins: string[] = [];

  try {
    const env = getCompilerEnv();
    isProductionHttps = env.NODE_ENV === 'production' && env.AUTH_ORIGIN.startsWith('https://');
    isDev = env.NODE_ENV === 'development';
    allowedOrigins = parseAllowedOrigins(env.AUTH_ORIGIN, env.AUTH_ALLOWED_ORIGINS);
  } catch {
    isProductionHttps = process.env.NODE_ENV === 'production';
    const fallbackOrigin = request.nextUrl.origin;
    if (fallbackOrigin && fallbackOrigin !== 'null') {
      allowedOrigins = [fallbackOrigin];
    }
  }

  const securityHeaders = buildSecurityHeaders({
    nonce,
    isProductionHttps,
    isDev,
    noStore: true,
  });

  const requestOrigin = request.headers.get('origin');
  const corsHeaders = buildCorsHeaders(requestOrigin, allowedOrigins);
  const path = request.nextUrl.pathname;

  if (request.method === 'OPTIONS') {
    if (!requestOrigin || !isOriginAllowed(requestOrigin, allowedOrigins)) {
      logCompilerSecurityEvent('warn', 'compiler.cors.preflight_blocked', {
        requestId,
        path,
        reasonCode: 'CORS_ORIGIN_REJECTED',
      });
      const blocked = NextResponse.json(
        {
          error: {
            code: 'CORS_ORIGIN_REJECTED',
            message: 'Cross-origin preflight request rejected.',
            requestId,
          },
        },
        { status: 403 },
      );
      for (const [k, v] of Object.entries({ ...securityHeaders, ...corsHeaders })) {
        blocked.headers.set(k, v);
      }
      blocked.headers.set('X-Request-Id', requestId);
      return blocked;
    }

    const preflight = new NextResponse(null, { status: 204 });
    for (const [k, v] of Object.entries({ ...securityHeaders, ...corsHeaders })) {
      preflight.headers.set(k, v);
    }
    preflight.headers.set('X-Request-Id', requestId);
    return preflight;
  }

  if (
    requestOrigin &&
    path.startsWith('/compiler/api/') &&
    !isOriginAllowed(requestOrigin, allowedOrigins)
  ) {
    logCompilerSecurityEvent('warn', 'compiler.cors.request_blocked', {
      requestId,
      path,
      reasonCode: 'CORS_ORIGIN_REJECTED',
    });
    const blocked = NextResponse.json(
      {
        error: {
          code: 'CORS_ORIGIN_REJECTED',
          message: 'Cross-origin request rejected.',
          requestId,
        },
      },
      { status: 403 },
    );
    for (const [k, v] of Object.entries({ ...securityHeaders, ...corsHeaders })) {
      blocked.headers.set(k, v);
    }
    blocked.headers.set('X-Request-Id', requestId);
    return blocked;
  }

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('x-request-id', requestId);
  requestHeaders.set('Content-Security-Policy', securityHeaders['Content-Security-Policy']!);

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });

  for (const [k, v] of Object.entries({ ...securityHeaders, ...corsHeaders })) {
    response.headers.set(k, v);
  }
  response.headers.set('X-Request-Id', requestId);

  return response;
}

export const config = {
  matcher: [
    {
      source: '/((?!_next/static|_next/image|favicon.ico).*)',
      missing: [
        { type: 'header', key: 'next-router-prefetch' },
        { type: 'header', key: 'purpose', value: 'prefetch' },
      ],
    },
  ],
};
