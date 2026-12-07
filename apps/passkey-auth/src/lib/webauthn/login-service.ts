import crypto from 'node:crypto';
import {
  generateAuthenticationOptions,
  type PublicKeyCredentialRequestOptionsJSON,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import type { AppEnv } from '../../env.ts';
import {
  LOGIN_OPTIONS_RATE_LIMIT,
  LOGIN_VERIFY_RATE_LIMIT,
  type RateLimitResult,
  type RateLimitStore,
} from '../rate-limit/limiter.ts';
import {
  buildSessionSetCookieHeader,
  generateOpaqueSessionToken,
  hashSessionToken,
  hashUserAgent,
} from '../session/session-cookie.ts';
import {
  type LoginRepository,
  loginOptionsRequestSchema,
  loginVerifyRequestSchema,
} from './login-types.ts';

export const LOGIN_CHALLENGE_TTL_MS = 120_000;

export class LoginServiceError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly rateLimit?: RateLimitResult | undefined;

  constructor(status: number, code: string, message: string, rateLimit?: RateLimitResult) {
    super(message);
    this.name = 'LoginServiceError';
    this.status = status;
    this.code = code;
    this.rateLimit = rateLimit;
  }
}

export interface LoginServiceDeps {
  repo: LoginRepository;
  rateLimiter: RateLimitStore;
  env: Pick<
    AppEnv,
    | 'NODE_ENV'
    | 'AUTH_ORIGIN'
    | 'AUTH_RP_ID'
    | 'AUDIT_HASH_KEY'
    | 'SESSION_IDLE_TTL_SECONDS'
    | 'SESSION_ABSOLUTE_TTL_SECONDS'
  >;
}

export interface LoginRequestContext {
  requestId: string;
  ipHmac: string;
  userAgent: string;
  priorSessionToken: string | null;
  now?: Date;
}

export interface LoginOptionsResult {
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
  rateLimit: RateLimitResult;
}

export interface LoginVerifiedResult {
  user: {
    id: string;
    email: string;
    displayName: string;
  };
  session: {
    id: string;
    authTime: string;
    expiresAt: string;
    absoluteExpiresAt: string;
  };
  setCookieHeader: string;
  rateLimit: RateLimitResult;
}

async function safeRecordAudit(
  repo: LoginRepository,
  ctx: LoginRequestContext,
  eventType: string,
  outcome: 'success' | 'failure' | 'blocked',
  reasonCode: string,
  extra?: {
    userId?: string | null;
    credentialId?: string | null;
    metadata?: Record<string, string | number | boolean | null>;
  },
): Promise<void> {
  try {
    await repo.recordAuditEvent({
      userId: extra?.userId ?? null,
      credentialId: extra?.credentialId ?? null,
      eventType,
      outcome,
      requestId: ctx.requestId,
      ipHmac: ctx.ipHmac,
      metadata: { reasonCode, ...(extra?.metadata ?? {}) },
    });
  } catch {
    // Audit logging failures never expose internal stack details.
  }
}

function timingSafeBase64UrlEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Generates WebAuthn authentication options for passwordless sign-in.
 * Omits allowCredentials for the primary usernameless discoverable flow.
 */
export async function createPasskeyLoginOptions(
  deps: LoginServiceDeps,
  rawBody: unknown,
  ctx: LoginRequestContext,
): Promise<LoginOptionsResult> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `login_options:${ctx.ipHmac}`,
    ctx.ipHmac,
    LOGIN_OPTIONS_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    await safeRecordAudit(deps.repo, ctx, 'RATE_LIMIT_TRIGGERED', 'blocked', 'LOGIN_OPTIONS_LIMIT');
    throw new LoginServiceError(
      429,
      'RATE_LIMITED',
      'Too many sign-in attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  const parsed = loginOptionsRequestSchema.safeParse(rawBody ?? {});
  if (!parsed.success) {
    throw new LoginServiceError(400, 'VALIDATION_ERROR', 'Invalid sign-in request.', rateLimit);
  }

  let allowCredentials: { id: string; transports?: string[] }[] | undefined;
  if (parsed.data.email) {
    const creds = await deps.repo.findActiveCredentialsByHandle(parsed.data.email);
    if (creds.length > 0) {
      allowCredentials = creds;
    }
  }

  const options = await generateAuthenticationOptions({
    rpID: deps.env.AUTH_RP_ID,
    timeout: LOGIN_CHALLENGE_TTL_MS,
    userVerification: 'required',
    ...(allowCredentials ? { allowCredentials } : {}),
  });

  const expiresAt = new Date(now.getTime() + LOGIN_CHALLENGE_TTL_MS);
  const { id: challengeId } = await deps.repo.createLoginChallenge({
    challenge: options.challenge,
    expiresAt,
  });

  await deps.repo.recordAuditEvent({
    eventType: 'LOGIN_OPTIONS_ISSUED',
    outcome: 'success',
    requestId: ctx.requestId,
    ipHmac: ctx.ipHmac,
    metadata: { discoverable: allowCredentials === undefined },
  });

  return { challengeId, options, rateLimit };
}

/**
 * Verifies a WebAuthn assertion, safely updates signCount (without falsely locking out
 * synced passkeys), rotates any prior session, and mints an HttpOnly opaque session cookie.
 */
export async function verifyPasskeyLogin(
  deps: LoginServiceDeps,
  rawBody: unknown,
  ctx: LoginRequestContext,
): Promise<LoginVerifiedResult> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `login_verify:${ctx.ipHmac}`,
    ctx.ipHmac,
    LOGIN_VERIFY_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    await safeRecordAudit(deps.repo, ctx, 'RATE_LIMIT_TRIGGERED', 'blocked', 'LOGIN_VERIFY_LIMIT');
    throw new LoginServiceError(
      429,
      'RATE_LIMITED',
      'Too many sign-in attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  const parsed = loginVerifyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    await safeRecordAudit(deps.repo, ctx, 'LOGIN_FAILED', 'failure', 'VALIDATION_ERROR');
    throw new LoginServiceError(
      400,
      'VALIDATION_ERROR',
      'Sign-in response payload is invalid.',
      rateLimit,
    );
  }

  const { challengeId, response } = parsed.data;
  const challengeRow = await deps.repo.consumeLoginChallenge(challengeId, now);
  if (!challengeRow) {
    await safeRecordAudit(
      deps.repo,
      ctx,
      'LOGIN_FAILED',
      'failure',
      'CHALLENGE_INVALID_OR_EXPIRED',
    );
    throw new LoginServiceError(
      401,
      'AUTHENTICATION_FAILED',
      'Sign-in could not be verified. Please start a new passkey prompt.',
      rateLimit,
    );
  }

  const credential = await deps.repo.findActiveCredentialById(response.id);
  if (!credential || credential.user.status !== 'active') {
    await safeRecordAudit(
      deps.repo,
      ctx,
      'LOGIN_FAILED',
      'failure',
      'UNKNOWN_OR_REVOKED_CREDENTIAL',
    );
    throw new LoginServiceError(
      401,
      'AUTHENTICATION_FAILED',
      'Sign-in could not be verified. Check that this passkey is still registered.',
      rateLimit,
    );
  }

  // Verify credential ownership via userHandle when supplied by the authenticator.
  if (
    response.response.userHandle &&
    !timingSafeBase64UrlEquals(response.response.userHandle, credential.user.webauthnUserId)
  ) {
    await safeRecordAudit(
      deps.repo,
      ctx,
      'LOGIN_FAILED',
      'failure',
      'CREDENTIAL_USER_HANDLE_MISMATCH',
      { userId: credential.user.id, credentialId: credential.credentialRecordId },
    );
    throw new LoginServiceError(
      401,
      'AUTHENTICATION_FAILED',
      'Sign-in could not be verified. Please try again.',
      rateLimit,
    );
  }

  const isSyncedPasskey = credential.deviceType === 'multiDevice' || credential.backedUp;

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challengeRow.challenge,
      expectedOrigin: deps.env.AUTH_ORIGIN,
      expectedRPID: deps.env.AUTH_RP_ID,
      requireUserVerification: true,
      credential: {
        id: credential.credentialId,
        publicKey: new Uint8Array(credential.publicKey),
        // Synced passkeys legitimately emit counter=0 or out-of-order counters across devices;
        // evaluate synced counter anomalies post-verification instead of causing false lockouts.
        counter: isSyncedPasskey ? 0 : credential.signCount,
        transports: credential.transports,
      },
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : '';
    if (!isSyncedPasskey && msg.includes('Response counter value')) {
      await safeRecordAudit(
        deps.repo,
        ctx,
        'PASSKEY_COUNTER_ANOMALY',
        'failure',
        'SINGLE_DEVICE_COUNTER_REGRESSION',
        { userId: credential.user.id, credentialId: credential.credentialRecordId },
      );
    } else {
      await safeRecordAudit(deps.repo, ctx, 'LOGIN_FAILED', 'failure', 'VERIFICATION_ERROR', {
        userId: credential.user.id,
        credentialId: credential.credentialRecordId,
      });
    }

    throw new LoginServiceError(
      401,
      'AUTHENTICATION_FAILED',
      'Sign-in could not be verified. Please try again.',
      rateLimit,
    );
  }

  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    await safeRecordAudit(deps.repo, ctx, 'LOGIN_FAILED', 'failure', 'ASSERTION_NOT_VERIFIED', {
      userId: credential.user.id,
      credentialId: credential.credentialRecordId,
    });
    throw new LoginServiceError(
      401,
      'AUTHENTICATION_FAILED',
      'Sign-in could not be verified. Device user verification is required.',
      rateLimit,
    );
  }

  const storedCounter = credential.signCount;
  const newCounter = verification.authenticationInfo.newCounter;
  const nextSignCount = Math.max(storedCounter, newCounter);
  const suspiciousSyncedRegression =
    isSyncedPasskey && storedCounter > 0 && newCounter <= storedCounter;

  const rawSessionToken = generateOpaqueSessionToken();
  const newTokenHash = hashSessionToken(rawSessionToken);
  const priorTokenHash = ctx.priorSessionToken ? hashSessionToken(ctx.priorSessionToken) : null;

  const expiresAt = new Date(now.getTime() + deps.env.SESSION_IDLE_TTL_SECONDS * 1000);
  const absoluteExpiresAt = new Date(now.getTime() + deps.env.SESSION_ABSOLUTE_TTL_SECONDS * 1000);
  const userAgentHash = hashUserAgent(ctx.userAgent, deps.env.AUDIT_HASH_KEY);

  const { sessionId } = await deps.repo.completeAuthenticatedLogin({
    credentialRecordId: credential.credentialRecordId,
    userId: credential.user.id,
    nextSignCount,
    deviceType: verification.authenticationInfo.credentialDeviceType,
    backedUp: verification.authenticationInfo.credentialBackedUp,
    priorTokenHash,
    newTokenHash,
    authTime: now,
    expiresAt,
    absoluteExpiresAt,
    ipHmac: ctx.ipHmac,
    userAgentHash,
    requestId: ctx.requestId,
    ...(suspiciousSyncedRegression ? { counterAnomaly: { storedCounter, newCounter } } : {}),
  });

  const setCookieHeader = buildSessionSetCookieHeader(
    rawSessionToken,
    deps.env.SESSION_IDLE_TTL_SECONDS,
    deps.env,
  );

  return {
    user: {
      id: credential.user.id,
      email: credential.user.handle,
      displayName: credential.user.displayName,
    },
    session: {
      id: sessionId,
      authTime: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      absoluteExpiresAt: absoluteExpiresAt.toISOString(),
    },
    setCookieHeader,
    rateLimit,
  };
}
