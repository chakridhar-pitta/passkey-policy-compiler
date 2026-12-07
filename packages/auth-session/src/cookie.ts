import crypto from 'node:crypto';
import { assertServerRuntime } from './server-only.ts';
import type { SessionConfig } from './types.ts';

export const SESSION_COOKIE_NAME = '__Host-session';

const OPAQUE_TOKEN_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const CONTROL_CHAR_REGEX = /[\u0000-\u001f\u007f]/;
const MAX_COOKIE_HEADER_LENGTH = 8_192;

export type ParsedSessionCookieResult =
  | { readonly status: 'valid'; readonly token: string }
  | { readonly status: 'missing' }
  | { readonly status: 'malformed' };

export function isSecureCookieContext(config: Pick<SessionConfig, 'nodeEnv' | 'authOrigin'>): boolean {
  return config.nodeEnv === 'production' || config.authOrigin.startsWith('https://');
}

export function hashSessionToken(rawToken: string): string {
  assertServerRuntime();
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Safely parses the `__Host-session` opaque token from an HTTP Cookie header.
 * Fails closed on control characters, duplicate `__Host-session` keys, JWT-like dot tokens,
 * quotes, or lengths outside the CSPRNG base64url range.
 */
export function parseSessionCookieHeader(cookieHeader: string | null | undefined): ParsedSessionCookieResult {
  assertServerRuntime();

  if (!cookieHeader || cookieHeader.trim().length === 0) {
    return { status: 'missing' };
  }

  if (cookieHeader.length > MAX_COOKIE_HEADER_LENGTH || CONTROL_CHAR_REGEX.test(cookieHeader)) {
    return { status: 'malformed' };
  }

  const pairs = cookieHeader.split(';');
  let matchedValue: string | null = null;
  let matchCount = 0;

  for (const pair of pairs) {
    const trimmedPair = pair.trim();
    if (trimmedPair.length === 0) {
      continue;
    }

    const eqIndex = trimmedPair.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }

    const name = trimmedPair.slice(0, eqIndex).trim();
    if (name !== SESSION_COOKIE_NAME) {
      continue;
    }

    matchCount += 1;
    if (matchCount > 1) {
      // Reject ambiguous duplicate __Host-session cookies to prevent cookie-tossing attacks.
      return { status: 'malformed' };
    }

    matchedValue = trimmedPair.slice(eqIndex + 1).trim();
  }

  if (matchCount === 0 || matchedValue === null) {
    return { status: 'missing' };
  }

  if (!OPAQUE_TOKEN_REGEX.test(matchedValue)) {
    return { status: 'malformed' };
  }

  return { status: 'valid', token: matchedValue };
}

export function parseSessionCookieFromRequest(request: Request): ParsedSessionCookieResult {
  return parseSessionCookieHeader(request.headers.get('cookie'));
}

/**
 * Builds an RFC 6265bis `__Host-session` Set-Cookie header scoped to the single public origin.
 * Never sets a `Domain` attribute and enforces `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` in prod.
 */
export function buildSessionSetCookieHeader(
  rawToken: string,
  maxAgeSeconds: number,
  config: Pick<SessionConfig, 'nodeEnv' | 'authOrigin'>,
): string {
  assertServerRuntime();

  if (!OPAQUE_TOKEN_REGEX.test(rawToken)) {
    throw new Error('Refusing to serialize malformed opaque session token.');
  }

  const parts = [
    `${SESSION_COOKIE_NAME}=${rawToken}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(1, Math.floor(maxAgeSeconds))}`,
  ];

  if (isSecureCookieContext(config)) {
    parts.push('Secure');
  }

  return parts.join('; ');
}

/**
 * Formats a cookie-clearing header for `__Host-session` with identical path/attribute scope and no Domain.
 */
export function buildClearSessionCookieHeader(
  config: Pick<SessionConfig, 'nodeEnv' | 'authOrigin'>,
): string {
  assertServerRuntime();

  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isSecureCookieContext(config)) {
    parts.push('Secure');
  }
  return parts.join('; ');
}
