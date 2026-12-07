import { NextResponse, type NextRequest } from 'next/server';
import { getEnv } from './env.ts';
import { buildSecurityHeaders, generateCspNonce } from './lib/security/headers.ts';

function isSensitiveNoStorePath(pathname: string): boolean {
  return (
    pathname.startsWith('/api/') || pathname === '/account' || pathname.startsWith('/account/')
  );
}

/**
 * Next.js 16 request proxy: attaches a fresh cryptographic CSP nonce, enforces strict
 * CSP without script 'unsafe-inline', sets production HSTS, and disables caching on sensitive routes.
 */
export function proxy(request: NextRequest): NextResponse {
  const nonce = generateCspNonce();
  let isProductionHttps = false;
  let isDev = process.env.NODE_ENV === 'development';

  try {
    const env = getEnv();
    isProductionHttps = env.NODE_ENV === 'production' && env.AUTH_ORIGIN.startsWith('https://');
    isDev = env.NODE_ENV === 'development';
  } catch {
    isProductionHttps = process.env.NODE_ENV === 'production';
  }

  const noStore = isSensitiveNoStorePath(request.nextUrl.pathname);
  const headers = buildSecurityHeaders({ nonce, isProductionHttps, isDev, noStore });

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', headers['Content-Security-Policy']!);

  const response = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  for (const [key, value] of Object.entries(headers)) {
    response.headers.set(key, value);
  }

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
