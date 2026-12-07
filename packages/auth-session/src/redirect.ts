export const AUTH_SIGN_IN_PATH = '/auth/sign-in';
export const COMPILER_BASE_PATH = '/compiler';

const CONTROL_OR_WHITESPACE_REGEX = /[\u0000-\u0020\u007f]/;
const SENSITIVE_QUERY_KEYS = new Set(['token', 'jwt', 'session', 'auth', 'bearer', 'secret']);

function hasEncodedBypassMarkers(input: string): boolean {
  const lower = input.toLowerCase();
  if (input.includes('\\') || lower.includes('%5c')) {
    return true;
  }
  if (lower.startsWith('/%2f') || lower.startsWith('/%2e') || lower.includes('%25')) {
    return true;
  }
  return false;
}

/**
 * Validates and normalizes return URLs strictly to approved local `/compiler` or `/compiler/*` paths.
 * Blocks external origins, protocol-relative URLs, backslashes, encoded path traversals,
 * script schemes, and sensitive query parameters. Returns `'/compiler'` on any invalid target.
 */
export function sanitizeCompilerReturnTo(rawReturnTo: string | null | undefined): string {
  if (!rawReturnTo || typeof rawReturnTo !== 'string') {
    return COMPILER_BASE_PATH;
  }

  const trimmed = rawReturnTo.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 2048 ||
    CONTROL_OR_WHITESPACE_REGEX.test(trimmed) ||
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.includes('@') ||
    hasEncodedBypassMarkers(trimmed)
  ) {
    return COMPILER_BASE_PATH;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, 'https://origin.invalid');
  } catch {
    return COMPILER_BASE_PATH;
  }

  if (parsed.origin !== 'https://origin.invalid' || parsed.protocol !== 'https:') {
    return COMPILER_BASE_PATH;
  }

  // Decode and inspect pathname to stop `/compiler/%2e%2e/auth` traversal after URL normalization.
  const normalizedPath = parsed.pathname;
  if (normalizedPath !== COMPILER_BASE_PATH && !normalizedPath.startsWith(`${COMPILER_BASE_PATH}/`)) {
    return COMPILER_BASE_PATH;
  }

  if (normalizedPath.includes('..') || normalizedPath.includes('//')) {
    return COMPILER_BASE_PATH;
  }

  // Strip sensitive token-bearing query parameters so tokens never appear in URLs.
  const safeSearch = new URLSearchParams();
  for (const [key, value] of parsed.searchParams.entries()) {
    if (!SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
      safeSearch.append(key, value);
    }
  }

  const query = safeSearch.toString();
  return query.length > 0 ? `${normalizedPath}?${query}` : normalizedPath;
}

/**
 * Returns true strictly if `rawReturnTo` passes all local `/compiler/*` open-redirect checks unchanged in path scope.
 */
export function isApprovedCompilerReturnUrl(rawReturnTo: string | null | undefined): boolean {
  if (!rawReturnTo || typeof rawReturnTo !== 'string') {
    return false;
  }
  const trimmed = rawReturnTo.trim();
  if (
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.includes('@') ||
    hasEncodedBypassMarkers(trimmed) ||
    CONTROL_OR_WHITESPACE_REGEX.test(trimmed)
  ) {
    return false;
  }
  try {
    const parsed = new URL(trimmed, 'https://origin.invalid');
    if (parsed.origin !== 'https://origin.invalid') {
      return false;
    }
    return (
      parsed.pathname === COMPILER_BASE_PATH ||
      parsed.pathname.startsWith(`${COMPILER_BASE_PATH}/`)
    );
  } catch {
    return false;
  }
}

/**
 * Builds the canonical sign-in redirect location on the single HTTPS origin (`/auth/sign-in`).
 * Only includes `returnTo` if the requested target is an approved local `/compiler/*` path.
 */
export function buildSignInRedirectLocation(requestedReturnTo?: string | null): string {
  if (!requestedReturnTo || !isApprovedCompilerReturnUrl(requestedReturnTo)) {
    return AUTH_SIGN_IN_PATH;
  }
  const safeReturnTo = sanitizeCompilerReturnTo(requestedReturnTo);
  return `${AUTH_SIGN_IN_PATH}?returnTo=${encodeURIComponent(safeReturnTo)}`;
}
