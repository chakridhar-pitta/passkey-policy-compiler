export const VALID_ROLES = ['user', 'admin'] as const;

export type AppRole = (typeof VALID_ROLES)[number];

export function isValidAppRole(role: unknown): role is AppRole {
  return typeof role === 'string' && (VALID_ROLES as readonly string[]).includes(role);
}

/**
 * Typed minimal authorization context passed across the compiler trust boundary.
 * Intentionally excludes raw tokens, token hashes, credential public keys, recovery codes, and PII.
 */
export interface AuthorizationContext {
  readonly userId: string;
  readonly role: AppRole;
  readonly sessionId: string;
  readonly authTime: Date;
  readonly expiresAt: Date;
  readonly absoluteExpiresAt: Date;
}

export interface SessionConfig {
  readonly nodeEnv: 'development' | 'test' | 'production';
  readonly authOrigin: string;
  readonly allowedOrigins?: readonly string[];
  readonly sessionIdleTtlSeconds: number;
  readonly sessionAbsoluteTtlSeconds: number;
  readonly recentPasskeyMaxAgeSeconds?: number;
}

/**
 * Server-side session row retrieved from PostgreSQL by SHA-256 token hash.
 * `role` is nullable/string here so unknown or missing roles always trigger default-deny validation.
 */
export interface StoredSessionRecord {
  readonly sessionId: string;
  readonly userId: string;
  readonly userStatus: string;
  readonly role: string | null | undefined;
  readonly authTime: Date;
  readonly lastSeenAt: Date;
  readonly expiresAt: Date;
  readonly absoluteExpiresAt: Date;
  readonly revokedAt: Date | null;
}

export interface SessionValidationStore {
  findSessionByTokenHash(tokenHash: string): Promise<StoredSessionRecord | null>;
  touchSession(sessionId: string, lastSeenAt: Date, nextExpiresAt: Date): Promise<void>;
}

export type AuthFailureCode =
  | 'SERVER_RUNTIME_REQUIRED'
  | 'UNAUTHENTICATED'
  | 'SESSION_EXPIRED'
  | 'SESSION_REVOKED'
  | 'MALFORMED_COOKIE'
  | 'FORBIDDEN'
  | 'UNKNOWN_ROLE_DENIED'
  | 'STEP_UP_REQUIRED'
  | 'ORIGIN_FORBIDDEN'
  | 'INVALID_CONTENT_TYPE';

export class AuthSessionError extends Error {
  public readonly status: 400 | 401 | 403;
  public readonly code: AuthFailureCode;

  constructor(status: 400 | 401 | 403, code: AuthFailureCode, message: string) {
    super(message);
    this.name = 'AuthSessionError';
    this.status = status;
    this.code = code;
  }
}
