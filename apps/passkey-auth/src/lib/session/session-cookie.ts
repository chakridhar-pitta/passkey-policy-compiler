import crypto from 'node:crypto';
import type { AppEnv } from '../../env.ts';

export const PROD_SESSION_COOKIE_NAME = '__Host-session';
export const DEV_SESSION_COOKIE_NAME = 'passkey_session';

export function isSecureCookieContext(env: Pick<AppEnv, 'NODE_ENV' | 'AUTH_ORIGIN'>): boolean {
  return env.NODE_ENV === 'production' || env.AUTH_ORIGIN.startsWith('https://');
}

export function getSessionCookieName(env: Pick<AppEnv, 'NODE_ENV' | 'AUTH_ORIGIN'>): string {
  return isSecureCookieContext(env) ? PROD_SESSION_COOKIE_NAME : DEV_SESSION_COOKIE_NAME;
}

export function generateOpaqueSessionToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

export function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function hashUserAgent(userAgent: string, auditHashKey: string): string {
  return crypto.createHmac('sha256', auditHashKey).update(userAgent).digest('hex');
}

/**
 * Extracts the opaque session token from Cookie headers without trusting other storage.
 */
export function extractSessionTokenFromRequest(
  request: Request,
  env: Pick<AppEnv, 'NODE_ENV' | 'AUTH_ORIGIN'>,
): string | null {
  const cookieHeader = request.headers.get('cookie');
  if (!cookieHeader) {
    return null;
  }

  const targetName = getSessionCookieName(env);
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const name = pair.slice(0, eqIndex).trim();
    if (name !== targetName) {
      continue;
    }
    const value = pair.slice(eqIndex + 1).trim();
    if (!value || !/^[A-Za-z0-9_-]{32,128}$/.test(value)) {
      return null;
    }
    return value;
  }

  return null;
}

/**
 * Formats an HttpOnly, SameSite=Lax, Path=/ cookie header (Secure + __Host- in production).
 */
export function buildSessionSetCookieHeader(
  rawToken: string,
  maxAgeSeconds: number,
  env: Pick<AppEnv, 'NODE_ENV' | 'AUTH_ORIGIN'>,
): string {
  const name = getSessionCookieName(env);
  const parts = [
    `${name}=${rawToken}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (isSecureCookieContext(env)) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

export function buildClearSessionCookieHeader(
  env: Pick<AppEnv, 'NODE_ENV' | 'AUTH_ORIGIN'>,
): string {
  return buildSessionSetCookieHeader('', 0, env);
}
