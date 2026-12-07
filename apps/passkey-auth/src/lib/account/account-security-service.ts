import crypto from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import type { AppEnv } from '../../env.ts';
import type { SafeAuditEventSummary, SafeCredentialSummary } from './account-queries.ts';
import {
  AccountCredentialConflictError,
  type AccountSecurityRepository,
  addPasskeyOptionsRequestSchema,
  addPasskeyVerifyRequestSchema,
  type AuthenticatedActor,
  type RecoveryCodeStatusView,
  recoveryRedeemOptionsRequestSchema,
  recoveryRedeemVerifyRequestSchema,
  renamePasskeyRequestSchema,
  STEP_UP_WINDOW_MS,
  stepUpVerifyRequestSchema,
} from './account-security-types.ts';
import {
  CREDENTIALS_MUTATE_RATE_LIMIT,
  LOGOUT_ALL_RATE_LIMIT,
  type RateLimitResult,
  type RateLimitStore,
  RECOVERY_REDEEM_HANDLE_RATE_LIMIT,
  RECOVERY_REDEEM_IP_RATE_LIMIT,
  RECOVERY_REGENERATE_RATE_LIMIT,
  STEP_UP_RATE_LIMIT,
} from '../rate-limit/limiter.ts';
import {
  generateRecoveryCodeBatch,
  hashRecoveryCode,
  verifyRecoveryCodeHash,
} from '../recovery/recovery-codes.ts';
import { hashClientIp } from '../security/origin.ts';
import {
  buildSessionSetCookieHeader,
  generateOpaqueSessionToken,
  hashSessionToken,
  hashUserAgent,
} from '../session/session-cookie.ts';
import {
  REGISTRATION_CHALLENGE_TTL_MS,
  SUPPORTED_REGISTRATION_ALGS,
} from '../webauthn/registration-service.ts';

const CHALLENGE_TTL_MS = REGISTRATION_CHALLENGE_TTL_MS;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class AccountSecurityError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly rateLimit?: RateLimitResult | undefined;

  constructor(status: number, code: string, message: string, rateLimit?: RateLimitResult) {
    super(message);
    this.name = 'AccountSecurityError';
    this.status = status;
    this.code = code;
    this.rateLimit = rateLimit;
  }
}

export interface AccountSecurityServiceDeps {
  repo: AccountSecurityRepository;
  rateLimiter: RateLimitStore;
  env: Pick<
    AppEnv,
    | 'NODE_ENV'
    | 'AUTH_ORIGIN'
    | 'AUTH_RP_ID'
    | 'AUTH_RP_NAME'
    | 'RECOVERY_PEPPER'
    | 'AUDIT_HASH_KEY'
    | 'SESSION_IDLE_TTL_SECONDS'
    | 'SESSION_ABSOLUTE_TTL_SECONDS'
  >;
}

export interface SecurityRequestContext {
  requestId: string;
  ipHmac: string;
  userAgent: string;
  now?: Date;
}

export function isStepUpFresh(authTime: Date, now: Date = new Date()): boolean {
  const ageMs = now.getTime() - authTime.getTime();
  return ageMs <= STEP_UP_WINDOW_MS;
}

async function safeAudit(
  repo: AccountSecurityRepository,
  ctx: SecurityRequestContext,
  eventType: string,
  outcome: 'success' | 'failure' | 'blocked',
  metadata: Record<string, string | number | boolean | null>,
  extra?: { userId?: string | null; credentialId?: string | null; sessionId?: string | null },
): Promise<void> {
  try {
    await repo.recordAuditEvent({
      userId: extra?.userId ?? null,
      credentialId: extra?.credentialId ?? null,
      sessionId: extra?.sessionId ?? null,
      eventType,
      outcome,
      requestId: ctx.requestId,
      ipHmac: ctx.ipHmac,
      metadata,
    });
  } catch {
    // Audit logging failures never propagate internal error details.
  }
}

async function assertFreshStepUp(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  action: string,
  ctx: SecurityRequestContext,
  now: Date,
  rateLimit: RateLimitResult,
): Promise<void> {
  if (!isStepUpFresh(actor.authTime, now)) {
    await safeAudit(
      deps.repo,
      ctx,
      'STEP_UP_REQUIRED_BLOCKED',
      'blocked',
      { action },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      403,
      'STEP_UP_REQUIRED',
      'Fresh passkey verification is required before performing this security action.',
      rateLimit,
    );
  }
}

function timingSafeStringEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Generates WebAuthn step-up verification options scoped to the signed-in user's active passkeys.
 */
export async function createStepUpOptions(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  ctx: SecurityRequestContext,
): Promise<{
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
  rateLimit: RateLimitResult;
}> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `step_up_options:${actor.userId}`,
    ctx.ipHmac,
    STEP_UP_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    await safeAudit(
      deps.repo,
      ctx,
      'RATE_LIMIT_TRIGGERED',
      'blocked',
      { reasonCode: 'STEP_UP_OPTIONS_LIMIT' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many verification attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  const profile = await deps.repo.findUserWebAuthnProfileById(actor.userId);
  if (!profile || profile.credentials.length === 0) {
    throw new AccountSecurityError(
      400,
      'NO_ACTIVE_PASSKEYS',
      'No active passkeys are available for verification. Enroll a passkey first.',
      rateLimit,
    );
  }

  const options = await generateAuthenticationOptions({
    rpID: deps.env.AUTH_RP_ID,
    timeout: CHALLENGE_TTL_MS,
    userVerification: 'required',
    allowCredentials: profile.credentials.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports,
    })),
  });

  const { id: challengeId } = await deps.repo.createUserBoundChallenge({
    challenge: options.challenge,
    ceremonyType: 'step_up',
    userId: actor.userId,
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
  });

  await safeAudit(
    deps.repo,
    ctx,
    'STEP_UP_OPTIONS_ISSUED',
    'success',
    { ceremonyType: 'step_up' },
    { userId: actor.userId, sessionId: actor.sessionId },
  );

  return { challengeId, options, rateLimit };
}

/**
 * Verifies a user-verified WebAuthn assertion for an already-authenticated user,
 * rotates their opaque session token, and refreshes authTime for sensitive actions.
 */
export async function verifyStepUpCeremony(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  rawBody: unknown,
  ctx: SecurityRequestContext,
): Promise<{
  verified: true;
  session: { id: string; authTime: string; expiresAt: string; absoluteExpiresAt: string };
  setCookieHeader: string;
  rateLimit: RateLimitResult;
}> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `step_up_verify:${actor.userId}`,
    ctx.ipHmac,
    STEP_UP_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    await safeAudit(
      deps.repo,
      ctx,
      'RATE_LIMIT_TRIGGERED',
      'blocked',
      { reasonCode: 'STEP_UP_VERIFY_LIMIT' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many verification attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  const parsed = stepUpVerifyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new AccountSecurityError(
      400,
      'VALIDATION_ERROR',
      'Passkey verification payload is invalid.',
      rateLimit,
    );
  }

  const { challengeId, response } = parsed.data;
  const challengeRow = await deps.repo.consumeStepUpChallenge(challengeId, actor.userId, now);
  if (!challengeRow) {
    await safeAudit(
      deps.repo,
      ctx,
      'STEP_UP_FAILED',
      'failure',
      { reasonCode: 'CHALLENGE_INVALID_OR_EXPIRED' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      401,
      'STEP_UP_FAILED',
      'Passkey verification expired or was invalid. Please verify again.',
      rateLimit,
    );
  }

  const credential = await deps.repo.findActiveCredentialForUserById(response.id, actor.userId);
  if (!credential || credential.user.status !== 'active') {
    await safeAudit(
      deps.repo,
      ctx,
      'STEP_UP_FAILED',
      'failure',
      { reasonCode: 'CREDENTIAL_NOT_OWNED_OR_REVOKED' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      401,
      'STEP_UP_FAILED',
      'That passkey is not active on this account.',
      rateLimit,
    );
  }

  if (
    response.response.userHandle &&
    !timingSafeStringEquals(response.response.userHandle, credential.user.webauthnUserId)
  ) {
    await safeAudit(
      deps.repo,
      ctx,
      'STEP_UP_FAILED',
      'failure',
      { reasonCode: 'CREDENTIAL_USER_HANDLE_MISMATCH' },
      {
        userId: actor.userId,
        credentialId: credential.credentialRecordId,
        sessionId: actor.sessionId,
      },
    );
    throw new AccountSecurityError(
      401,
      'STEP_UP_FAILED',
      'Passkey verification could not be confirmed.',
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
        counter: isSyncedPasskey ? 0 : credential.signCount,
        transports: credential.transports,
      },
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : '';
    const reasonCode =
      !isSyncedPasskey && msg.includes('Response counter value')
        ? 'SINGLE_DEVICE_COUNTER_REGRESSION'
        : 'VERIFICATION_ERROR';
    await safeAudit(
      deps.repo,
      ctx,
      reasonCode === 'SINGLE_DEVICE_COUNTER_REGRESSION'
        ? 'PASSKEY_COUNTER_ANOMALY'
        : 'STEP_UP_FAILED',
      'failure',
      { reasonCode },
      {
        userId: actor.userId,
        credentialId: credential.credentialRecordId,
        sessionId: actor.sessionId,
      },
    );
    throw new AccountSecurityError(
      401,
      'STEP_UP_FAILED',
      'Passkey verification could not be confirmed. Please try again.',
      rateLimit,
    );
  }

  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    await safeAudit(
      deps.repo,
      ctx,
      'STEP_UP_FAILED',
      'failure',
      { reasonCode: 'USER_VERIFICATION_MISSING' },
      {
        userId: actor.userId,
        credentialId: credential.credentialRecordId,
        sessionId: actor.sessionId,
      },
    );
    throw new AccountSecurityError(
      401,
      'STEP_UP_FAILED',
      'User verification on your device is required to continue.',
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
  const expiresAt = new Date(now.getTime() + deps.env.SESSION_IDLE_TTL_SECONDS * 1000);
  const absoluteExpiresAt = new Date(now.getTime() + deps.env.SESSION_ABSOLUTE_TTL_SECONDS * 1000);
  const userAgentHash = hashUserAgent(ctx.userAgent, deps.env.AUDIT_HASH_KEY);

  const { sessionId } = await deps.repo.completeStepUpLogin({
    credentialRecordId: credential.credentialRecordId,
    userId: actor.userId,
    nextSignCount,
    deviceType: verification.authenticationInfo.credentialDeviceType,
    backedUp: verification.authenticationInfo.credentialBackedUp,
    priorSessionId: actor.sessionId,
    newTokenHash,
    authTime: now,
    expiresAt,
    absoluteExpiresAt,
    ipHmac: ctx.ipHmac,
    userAgentHash,
    requestId: ctx.requestId,
    ...(suspiciousSyncedRegression ? { counterAnomaly: { storedCounter, newCounter } } : {}),
  });

  return {
    verified: true,
    session: {
      id: sessionId,
      authTime: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      absoluteExpiresAt: absoluteExpiresAt.toISOString(),
    },
    setCookieHeader: buildSessionSetCookieHeader(
      rawSessionToken,
      deps.env.SESSION_IDLE_TTL_SECONDS,
      deps.env,
    ),
    rateLimit,
  };
}

export async function listUserPasskeys(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
): Promise<{ credentials: SafeCredentialSummary[] }> {
  const credentials = await deps.repo.listSafeCredentialsByUserId(actor.userId);
  return { credentials };
}

export async function listUserAuditEvents(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
): Promise<{ events: SafeAuditEventSummary[] }> {
  const events = await deps.repo.listSafeAuditEventsByUserId(actor.userId, 25);
  return { events };
}

/**
 * Updates the user-visible label of a passkey owned by the signed-in user.
 */
export async function renameUserPasskey(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  credentialRowId: string,
  rawBody: unknown,
  ctx: SecurityRequestContext,
): Promise<{ credential: SafeCredentialSummary; rateLimit: RateLimitResult }> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `credentials_rename:${actor.userId}`,
    ctx.ipHmac,
    CREDENTIALS_MUTATE_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many credential updates. Please wait before trying again.',
      rateLimit,
    );
  }

  if (!UUID_REGEX.test(credentialRowId)) {
    throw new AccountSecurityError(404, 'CREDENTIAL_NOT_FOUND', 'Passkey not found.', rateLimit);
  }

  const parsed = renamePasskeyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new AccountSecurityError(
      400,
      'VALIDATION_ERROR',
      'Please enter a passkey name between 1 and 64 characters.',
      rateLimit,
    );
  }

  const updated = await deps.repo.renameCredentialForUser({
    userId: actor.userId,
    credentialRowId,
    friendlyName: parsed.data.friendlyName,
    sessionId: actor.sessionId,
    requestId: ctx.requestId,
    ipHmac: ctx.ipHmac,
    now,
  });

  if (!updated) {
    throw new AccountSecurityError(404, 'CREDENTIAL_NOT_FOUND', 'Passkey not found.', rateLimit);
  }

  return { credential: updated, rateLimit };
}

/**
 * Issues WebAuthn registration options to add another discoverable passkey.
 * Requires fresh passkey authentication with required user verification.
 */
export async function createAddPasskeyOptions(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  rawBody: unknown,
  ctx: SecurityRequestContext,
): Promise<{
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
  rateLimit: RateLimitResult;
}> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `credentials_add:${actor.userId}`,
    ctx.ipHmac,
    CREDENTIALS_MUTATE_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many passkey enrollment attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  await assertFreshStepUp(deps, actor, 'add_credential', ctx, now, rateLimit);

  const parsed = addPasskeyOptionsRequestSchema.safeParse(rawBody ?? {});
  if (!parsed.success) {
    throw new AccountSecurityError(
      400,
      'VALIDATION_ERROR',
      'Invalid passkey enrollment request.',
      rateLimit,
    );
  }

  const profile = await deps.repo.findUserWebAuthnProfileById(actor.userId);
  if (!profile) {
    throw new AccountSecurityError(401, 'UNAUTHENTICATED', 'Authentication required.', rateLimit);
  }

  const options = await generateRegistrationOptions({
    rpName: deps.env.AUTH_RP_NAME,
    rpID: deps.env.AUTH_RP_ID,
    userName: profile.handle,
    userDisplayName: profile.displayName,
    userID: isoBase64URL.toBuffer(profile.webauthnUserId),
    timeout: CHALLENGE_TTL_MS,
    attestationType: 'none',
    supportedAlgorithmIDs: SUPPORTED_REGISTRATION_ALGS,
    excludeCredentials: profile.credentials.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports,
    })),
    authenticatorSelection: {
      residentKey: 'required',
      requireResidentKey: true,
      userVerification: 'required',
    },
  });

  const { id: challengeId } = await deps.repo.createUserBoundChallenge({
    challenge: options.challenge,
    ceremonyType: 'add_credential',
    userId: actor.userId,
    webauthnUserId: profile.webauthnUserId,
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
  });

  await safeAudit(
    deps.repo,
    ctx,
    'PASSKEY_ADD_OPTIONS_ISSUED',
    'success',
    { ceremonyType: 'add_credential' },
    { userId: actor.userId, sessionId: actor.sessionId },
  );

  return { challengeId, options, rateLimit };
}

/**
 * Verifies attestation for adding another passkey to the authenticated user's account.
 */
export async function verifyAddPasskey(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  rawBody: unknown,
  ctx: SecurityRequestContext,
): Promise<{ credential: SafeCredentialSummary; rateLimit: RateLimitResult }> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `credentials_add:${actor.userId}`,
    ctx.ipHmac,
    CREDENTIALS_MUTATE_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many passkey enrollment attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  await assertFreshStepUp(deps, actor, 'add_credential', ctx, now, rateLimit);

  const parsed = addPasskeyVerifyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new AccountSecurityError(
      400,
      'VALIDATION_ERROR',
      'Passkey registration payload is invalid.',
      rateLimit,
    );
  }

  const { challengeId, friendlyName, response } = parsed.data;
  const challengeRow = await deps.repo.consumeAddCredentialChallenge(
    challengeId,
    actor.userId,
    now,
  );
  if (!challengeRow) {
    await safeAudit(
      deps.repo,
      ctx,
      'PASSKEY_ADD_FAILED',
      'failure',
      { reasonCode: 'CHALLENGE_INVALID_OR_EXPIRED' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      400,
      'REGISTRATION_FAILED',
      'Passkey enrollment expired or could not be verified. Please try again.',
      rateLimit,
    );
  }

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: challengeRow.challenge,
      expectedOrigin: deps.env.AUTH_ORIGIN,
      expectedRPID: deps.env.AUTH_RP_ID,
      requireUserPresence: true,
      requireUserVerification: true,
      supportedAlgorithmIDs: SUPPORTED_REGISTRATION_ALGS,
    });
  } catch {
    await safeAudit(
      deps.repo,
      ctx,
      'PASSKEY_ADD_FAILED',
      'failure',
      { reasonCode: 'WEBAUTHN_VERIFICATION_ERROR' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      400,
      'REGISTRATION_FAILED',
      'Passkey enrollment could not be verified. Please start a new passkey prompt.',
      rateLimit,
    );
  }

  if (!verification.verified || !verification.registrationInfo) {
    throw new AccountSecurityError(
      400,
      'REGISTRATION_FAILED',
      'Passkey enrollment could not be verified. Please try again.',
      rateLimit,
    );
  }

  if (!verification.registrationInfo.userVerified) {
    await safeAudit(
      deps.repo,
      ctx,
      'PASSKEY_ADD_FAILED',
      'failure',
      { reasonCode: 'USER_VERIFICATION_MISSING' },
      { userId: actor.userId, sessionId: actor.sessionId },
    );
    throw new AccountSecurityError(
      400,
      'REGISTRATION_FAILED',
      'User verification on your device is required to add a passkey.',
      rateLimit,
    );
  }

  const info = verification.registrationInfo;
  try {
    const credential = await deps.repo.persistAdditionalCredential({
      userId: actor.userId,
      credentialId: info.credential.id,
      publicKey: Buffer.from(info.credential.publicKey),
      signCount: info.credential.counter,
      transports: info.credential.transports ?? response.response.transports ?? [],
      backupEligible: info.credentialDeviceType === 'multiDevice',
      backedUp: info.credentialBackedUp,
      deviceType: info.credentialDeviceType,
      authenticatorAttachment: response.authenticatorAttachment ?? null,
      aaguid: info.aaguid,
      friendlyName: friendlyName ?? 'Additional passkey',
      sessionId: actor.sessionId,
      requestId: ctx.requestId,
      ipHmac: ctx.ipHmac,
    });
    return { credential, rateLimit };
  } catch (error) {
    if (error instanceof AccountCredentialConflictError) {
      await safeAudit(
        deps.repo,
        ctx,
        'PASSKEY_ADD_FAILED',
        'failure',
        { reasonCode: 'DUPLICATE_CREDENTIAL' },
        { userId: actor.userId, sessionId: actor.sessionId },
      );
      throw new AccountSecurityError(
        409,
        'CREDENTIAL_ALREADY_REGISTERED',
        'This passkey is already registered.',
        rateLimit,
      );
    }
    throw error;
  }
}

/**
 * Removes a passkey owned by the user after fresh passkey verification.
 * Blocks removing the final passkey unless verified active recovery codes exist.
 */
export async function removeUserPasskey(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  credentialRowId: string,
  ctx: SecurityRequestContext,
): Promise<{ ok: true; remainingPasskeys: number; rateLimit: RateLimitResult }> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `credentials_delete:${actor.userId}`,
    ctx.ipHmac,
    CREDENTIALS_MUTATE_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many passkey removal attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  await assertFreshStepUp(deps, actor, 'remove_credential', ctx, now, rateLimit);

  if (!UUID_REGEX.test(credentialRowId)) {
    throw new AccountSecurityError(404, 'CREDENTIAL_NOT_FOUND', 'Passkey not found.', rateLimit);
  }

  const outcome = await deps.repo.removeCredentialForUser({
    userId: actor.userId,
    credentialRowId,
    sessionId: actor.sessionId,
    requestId: ctx.requestId,
    ipHmac: ctx.ipHmac,
    now,
  });

  if (outcome.status === 'not_found') {
    throw new AccountSecurityError(404, 'CREDENTIAL_NOT_FOUND', 'Passkey not found.', rateLimit);
  }

  if (outcome.status === 'last_credential_protected') {
    throw new AccountSecurityError(
      409,
      'LAST_CREDENTIAL_PROTECTED',
      'You cannot remove your final passkey unless active one-time recovery codes exist on your account.',
      rateLimit,
    );
  }

  return { ok: true, remainingPasskeys: outcome.remainingPasskeys, rateLimit };
}

/**
 * Revokes all other active sessions for the signed-in user while preserving the current session.
 * Requires fresh passkey verification.
 */
export async function revokeOtherUserSessions(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  ctx: SecurityRequestContext,
): Promise<{ ok: true; revokedCount: number; rateLimit: RateLimitResult }> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `logout_all:${actor.userId}`,
    ctx.ipHmac,
    LOGOUT_ALL_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many session revocation attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  await assertFreshStepUp(deps, actor, 'revoke_other_sessions', ctx, now, rateLimit);

  const result = await deps.repo.revokeOtherSessionsForUser({
    userId: actor.userId,
    currentSessionId: actor.sessionId,
    requestId: ctx.requestId,
    ipHmac: ctx.ipHmac,
    now,
  });

  return { ok: true, revokedCount: result.revokedCount, rateLimit };
}

export async function getRecoveryCodeStatusForUser(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  now: Date = new Date(),
): Promise<RecoveryCodeStatusView> {
  return deps.repo.getRecoveryCodeStatus(actor.userId, now);
}

/**
 * Replaces any existing recovery codes with 10 newly generated CSPRNG one-time recovery codes.
 * Requires fresh passkey verification, stores only keyed HMAC-SHA256 digests, and returns plaintext codes once.
 */
export async function regenerateRecoveryCodesForUser(
  deps: AccountSecurityServiceDeps,
  actor: AuthenticatedActor,
  ctx: SecurityRequestContext,
): Promise<{
  batchVersion: number;
  codes: string[];
  remainingCount: number;
  generatedAt: string;
  rateLimit: RateLimitResult;
}> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `recovery_regenerate:${actor.userId}`,
    ctx.ipHmac,
    RECOVERY_REGENERATE_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Recovery code regeneration is temporarily rate-limited. Please wait before trying again.',
      rateLimit,
    );
  }

  await assertFreshStepUp(deps, actor, 'regenerate_recovery_codes', ctx, now, rateLimit);

  const plaintextCodes = generateRecoveryCodeBatch();
  const codeHashes = plaintextCodes.map((code) => hashRecoveryCode(code, deps.env.RECOVERY_PEPPER));

  const persisted = await deps.repo.replaceRecoveryCodesForUser({
    userId: actor.userId,
    sessionId: actor.sessionId,
    codeHashes,
    requestId: ctx.requestId,
    ipHmac: ctx.ipHmac,
    now,
  });

  return {
    batchVersion: persisted.batchVersion,
    codes: plaintextCodes,
    remainingCount: persisted.remainingCount,
    generatedAt: persisted.generatedAt.toISOString(),
    rateLimit,
  };
}

/**
 * Validates a recovery code against rate limits and keyed hashes, then issues a mandatory
 * WebAuthn passkey enrollment challenge (`recovery_enroll`) before access is restored.
 */
export async function createRecoveryRedeemOptions(
  deps: AccountSecurityServiceDeps,
  rawBody: unknown,
  ctx: SecurityRequestContext,
): Promise<{
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
  rateLimit: RateLimitResult;
}> {
  const now = ctx.now ?? new Date();
  const ipLimit = await deps.rateLimiter.consume(
    `recovery_redeem_ip:${ctx.ipHmac}`,
    ctx.ipHmac,
    RECOVERY_REDEEM_IP_RATE_LIMIT,
    now,
  );

  if (!ipLimit.allowed) {
    await safeAudit(deps.repo, ctx, 'RATE_LIMIT_TRIGGERED', 'blocked', {
      reasonCode: 'RECOVERY_REDEEM_IP_LIMIT',
    });
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many account recovery attempts. Please wait before trying again.',
      ipLimit,
    );
  }

  const parsed = recoveryRedeemOptionsRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new AccountSecurityError(
      400,
      'VALIDATION_ERROR',
      'Please enter a valid email address and recovery code.',
      ipLimit,
    );
  }

  const { email, recoveryCode } = parsed.data;
  const emailHash = hashClientIp(email, deps.env.AUDIT_HASH_KEY);
  const handleLimit = await deps.rateLimiter.consume(
    `recovery_redeem_handle:${emailHash}`,
    emailHash,
    RECOVERY_REDEEM_HANDLE_RATE_LIMIT,
    now,
  );

  if (!handleLimit.allowed) {
    await safeAudit(deps.repo, ctx, 'RATE_LIMIT_TRIGGERED', 'blocked', {
      reasonCode: 'RECOVERY_REDEEM_HANDLE_LIMIT',
    });
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many account recovery attempts. Please wait before trying again.',
      handleLimit,
    );
  }

  const effectiveLimit = handleLimit.remaining < ipLimit.remaining ? handleLimit : ipLimit;

  const profile = await deps.repo.findUserWebAuthnProfileByHandle(email);
  if (!profile) {
    await safeAudit(deps.repo, ctx, 'RECOVERY_REDEEM_FAILED', 'failure', {
      reasonCode: 'RECOVERY_UNVERIFIED',
    });
    throw new AccountSecurityError(
      401,
      'RECOVERY_INVALID',
      'The email address or recovery code could not be verified.',
      effectiveLimit,
    );
  }

  const activeCodes = await deps.repo.findActiveRecoveryCodesByUserId(profile.id, now);
  let matchedCodeId: string | null = null;
  for (const record of activeCodes) {
    const matched = verifyRecoveryCodeHash(recoveryCode, record.codeHash, deps.env.RECOVERY_PEPPER);
    if (matched && matchedCodeId === null) {
      matchedCodeId = record.id;
    }
  }

  if (!matchedCodeId) {
    await safeAudit(
      deps.repo,
      ctx,
      'RECOVERY_REDEEM_FAILED',
      'failure',
      { reasonCode: 'RECOVERY_CODE_MISMATCH' },
      { userId: profile.id },
    );
    throw new AccountSecurityError(
      401,
      'RECOVERY_INVALID',
      'The email address or recovery code could not be verified.',
      effectiveLimit,
    );
  }

  const options = await generateRegistrationOptions({
    rpName: deps.env.AUTH_RP_NAME,
    rpID: deps.env.AUTH_RP_ID,
    userName: profile.handle,
    userDisplayName: profile.displayName,
    userID: isoBase64URL.toBuffer(profile.webauthnUserId),
    timeout: CHALLENGE_TTL_MS,
    attestationType: 'none',
    supportedAlgorithmIDs: SUPPORTED_REGISTRATION_ALGS,
    excludeCredentials: profile.credentials.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports,
    })),
    authenticatorSelection: {
      residentKey: 'required',
      requireResidentKey: true,
      userVerification: 'required',
    },
  });

  const { id: challengeId } = await deps.repo.createUserBoundChallenge({
    challenge: options.challenge,
    ceremonyType: 'recovery_enroll',
    userId: profile.id,
    webauthnUserId: profile.webauthnUserId,
    recoveryCodeId: matchedCodeId,
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
  });

  await safeAudit(
    deps.repo,
    ctx,
    'RECOVERY_ENROLL_STARTED',
    'success',
    { ceremonyType: 'recovery_enroll' },
    { userId: profile.id },
  );

  return { challengeId, options, rateLimit: effectiveLimit };
}

/**
 * Completes recovery-code redemption ONLY after verifying immediate registration of a new
 * discoverable passkey with required user verification. Atomically burns the recovery code,
 * revokes all existing sessions, stores the new passkey, and issues a fresh session.
 */
export async function verifyRecoveryRedeem(
  deps: AccountSecurityServiceDeps,
  rawBody: unknown,
  ctx: SecurityRequestContext,
): Promise<{
  user: { id: string; email: string; displayName: string };
  credential: SafeCredentialSummary;
  remainingRecoveryCodes: number;
  revokedSessionsCount: number;
  session: { id: string; authTime: string; expiresAt: string; absoluteExpiresAt: string };
  setCookieHeader: string;
  rateLimit: RateLimitResult;
}> {
  const now = ctx.now ?? new Date();
  const rateLimit = await deps.rateLimiter.consume(
    `recovery_redeem_verify:${ctx.ipHmac}`,
    ctx.ipHmac,
    RECOVERY_REDEEM_IP_RATE_LIMIT,
    now,
  );

  if (!rateLimit.allowed) {
    await safeAudit(deps.repo, ctx, 'RATE_LIMIT_TRIGGERED', 'blocked', {
      reasonCode: 'RECOVERY_VERIFY_LIMIT',
    });
    throw new AccountSecurityError(
      429,
      'RATE_LIMITED',
      'Too many account recovery attempts. Please wait before trying again.',
      rateLimit,
    );
  }

  const parsed = recoveryRedeemVerifyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new AccountSecurityError(
      400,
      'VALIDATION_ERROR',
      'Passkey recovery payload is invalid.',
      rateLimit,
    );
  }

  const { challengeId, friendlyName, response } = parsed.data;
  const challengeRow = await deps.repo.consumeRecoveryEnrollChallenge(challengeId, now);
  if (!challengeRow || !challengeRow.userId || !challengeRow.recoveryCodeId) {
    await safeAudit(deps.repo, ctx, 'RECOVERY_REDEEM_FAILED', 'failure', {
      reasonCode: 'CHALLENGE_INVALID_OR_EXPIRED',
    });
    throw new AccountSecurityError(
      401,
      'RECOVERY_INVALID',
      'Recovery verification expired or was invalid. Please start recovery again.',
      rateLimit,
    );
  }

  const profile = await deps.repo.findUserWebAuthnProfileById(challengeRow.userId);
  if (!profile) {
    throw new AccountSecurityError(
      401,
      'RECOVERY_INVALID',
      'Recovery verification could not be completed.',
      rateLimit,
    );
  }

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: challengeRow.challenge,
      expectedOrigin: deps.env.AUTH_ORIGIN,
      expectedRPID: deps.env.AUTH_RP_ID,
      requireUserPresence: true,
      requireUserVerification: true,
      supportedAlgorithmIDs: SUPPORTED_REGISTRATION_ALGS,
    });
  } catch {
    await safeAudit(
      deps.repo,
      ctx,
      'RECOVERY_REDEEM_FAILED',
      'failure',
      { reasonCode: 'WEBAUTHN_VERIFICATION_ERROR' },
      { userId: profile.id },
    );
    throw new AccountSecurityError(
      400,
      'RECOVERY_ENROLL_FAILED',
      'New passkey verification failed. Please retry recovery to enroll a new passkey.',
      rateLimit,
    );
  }

  if (!verification.verified || !verification.registrationInfo) {
    throw new AccountSecurityError(
      400,
      'RECOVERY_ENROLL_FAILED',
      'New passkey verification failed. Please try again.',
      rateLimit,
    );
  }

  if (!verification.registrationInfo.userVerified) {
    await safeAudit(
      deps.repo,
      ctx,
      'RECOVERY_REDEEM_FAILED',
      'failure',
      { reasonCode: 'USER_VERIFICATION_MISSING' },
      { userId: profile.id },
    );
    throw new AccountSecurityError(
      400,
      'RECOVERY_ENROLL_FAILED',
      'Device user verification is required to enroll your recovery passkey.',
      rateLimit,
    );
  }

  const rawSessionToken = generateOpaqueSessionToken();
  const newTokenHash = hashSessionToken(rawSessionToken);
  const expiresAt = new Date(now.getTime() + deps.env.SESSION_IDLE_TTL_SECONDS * 1000);
  const absoluteExpiresAt = new Date(now.getTime() + deps.env.SESSION_ABSOLUTE_TTL_SECONDS * 1000);
  const userAgentHash = hashUserAgent(ctx.userAgent, deps.env.AUDIT_HASH_KEY);
  const info = verification.registrationInfo;

  let redeemed;
  try {
    redeemed = await deps.repo.completeRecoveryRedeem({
      userId: profile.id,
      recoveryCodeId: challengeRow.recoveryCodeId,
      credentialId: info.credential.id,
      publicKey: Buffer.from(info.credential.publicKey),
      signCount: info.credential.counter,
      transports: info.credential.transports ?? response.response.transports ?? [],
      backupEligible: info.credentialDeviceType === 'multiDevice',
      backedUp: info.credentialBackedUp,
      deviceType: info.credentialDeviceType,
      authenticatorAttachment: response.authenticatorAttachment ?? null,
      aaguid: info.aaguid,
      friendlyName: friendlyName ?? 'Recovery passkey',
      newTokenHash,
      authTime: now,
      expiresAt,
      absoluteExpiresAt,
      ipHmac: ctx.ipHmac,
      userAgentHash,
      requestId: ctx.requestId,
    });
  } catch (error) {
    if (error instanceof AccountCredentialConflictError) {
      await safeAudit(
        deps.repo,
        ctx,
        'RECOVERY_REDEEM_FAILED',
        'failure',
        { reasonCode: 'DUPLICATE_CREDENTIAL' },
        { userId: profile.id },
      );
      throw new AccountSecurityError(
        409,
        'CREDENTIAL_ALREADY_REGISTERED',
        'That passkey is already registered. Use a fresh passkey or authenticator to complete recovery.',
        rateLimit,
      );
    }
    throw error;
  }

  if (redeemed.status === 'code_unavailable') {
    await safeAudit(
      deps.repo,
      ctx,
      'RECOVERY_REDEEM_FAILED',
      'failure',
      { reasonCode: 'CODE_ALREADY_CONSUMED' },
      { userId: profile.id },
    );
    throw new AccountSecurityError(
      401,
      'RECOVERY_INVALID',
      'That recovery code has already been used or revoked.',
      rateLimit,
    );
  }

  return {
    user: {
      id: profile.id,
      email: profile.handle,
      displayName: profile.displayName,
    },
    credential: redeemed.credential,
    remainingRecoveryCodes: redeemed.remainingRecoveryCodes,
    revokedSessionsCount: redeemed.revokedSessionsCount,
    session: {
      id: redeemed.sessionId,
      authTime: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      absoluteExpiresAt: absoluteExpiresAt.toISOString(),
    },
    setCookieHeader: buildSessionSetCookieHeader(
      rawSessionToken,
      deps.env.SESSION_IDLE_TTL_SECONDS,
      deps.env,
    ),
    rateLimit,
  };
}
