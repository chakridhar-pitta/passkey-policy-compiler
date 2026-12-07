import crypto from 'node:crypto';
import {
  generateRegistrationOptions,
  type PublicKeyCredentialCreationOptionsJSON,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { COSEALG, isoBase64URL } from '@simplewebauthn/server/helpers';
import type { AppEnv } from '../../env.ts';
import {
  type PersistedRegistrationResult,
  RegistrationConflictError,
  type RegistrationRepository,
  registerOptionsRequestSchema,
  registerVerifyRequestSchema,
} from './registration-types.ts';

export const REGISTRATION_CHALLENGE_TTL_MS = 120_000;
export const SUPPORTED_REGISTRATION_ALGS: number[] = [COSEALG.ES256, COSEALG.RS256];

export class RegistrationServiceError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'RegistrationServiceError';
    this.status = status;
    this.code = code;
  }
}

export interface RegistrationServiceDeps {
  repo: RegistrationRepository;
  env: Pick<AppEnv, 'AUTH_ORIGIN' | 'AUTH_RP_ID' | 'AUTH_RP_NAME'>;
}

export interface RegistrationContext {
  requestId: string;
  ipHmac: string;
}

export interface RegistrationOptionsResult {
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}

async function safeAuditFailure(
  repo: RegistrationRepository,
  ctx: RegistrationContext,
  eventType: string,
  reasonCode: string,
): Promise<void> {
  try {
    await repo.recordAuditEvent({
      eventType,
      outcome: 'failure',
      requestId: ctx.requestId,
      ipHmac: ctx.ipHmac,
      metadata: { reasonCode },
    });
  } catch {
    // Audit write failures must not leak internal errors to callers.
  }
}

/**
 * Generates WebAuthn discoverable passkey registration options and persists a short-lived
 * single-use challenge server-side. Returns 200 without disclosing whether an account exists.
 */
export async function createPasskeyRegistrationOptions(
  deps: RegistrationServiceDeps,
  rawBody: unknown,
  ctx: RegistrationContext,
): Promise<RegistrationOptionsResult> {
  const parsed = registerOptionsRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new RegistrationServiceError(
      400,
      'VALIDATION_ERROR',
      'Please enter a valid email address and display name.',
    );
  }

  const { email, displayName } = parsed.data;
  const existing = await deps.repo.findExistingAccountByHandle(email);

  // If the account already exists, exclude its existing credential IDs per WebAuthn spec.
  // Never short-circuit with "email already exists" so account enumeration is minimized.
  const webauthnUserId = existing?.webauthnUserId ?? crypto.randomBytes(32).toString('base64url');
  const userIdBytes = isoBase64URL.toBuffer(webauthnUserId);

  const options = await generateRegistrationOptions({
    rpName: deps.env.AUTH_RP_NAME,
    rpID: deps.env.AUTH_RP_ID,
    userName: email,
    userDisplayName: displayName,
    userID: userIdBytes,
    timeout: REGISTRATION_CHALLENGE_TTL_MS,
    attestationType: 'none',
    supportedAlgorithmIDs: SUPPORTED_REGISTRATION_ALGS,
    excludeCredentials:
      existing?.credentials.map((cred) => ({
        id: cred.credentialId,
        transports: cred.transports,
      })) ?? [],
    authenticatorSelection: {
      residentKey: 'required',
      requireResidentKey: true,
      userVerification: 'required',
    },
  });

  const expiresAt = new Date(Date.now() + REGISTRATION_CHALLENGE_TTL_MS);
  const { id: challengeId } = await deps.repo.createSignupChallenge({
    challenge: options.challenge,
    pendingHandle: email,
    pendingDisplayName: displayName,
    webauthnUserId,
    expiresAt,
  });

  await deps.repo.recordAuditEvent({
    eventType: 'REGISTRATION_OPTIONS_ISSUED',
    outcome: 'success',
    requestId: ctx.requestId,
    ipHmac: ctx.ipHmac,
    metadata: { ceremonyType: 'signup' },
  });

  return { challengeId, options };
}

/**
 * Verifies a WebAuthn passkey registration assertion and atomically creates the user and
 * public-key credential in PostgreSQL. Does not create any login session or cookie.
 */
export async function verifyPasskeyRegistration(
  deps: RegistrationServiceDeps,
  rawBody: unknown,
  ctx: RegistrationContext,
): Promise<PersistedRegistrationResult> {
  const parsed = registerVerifyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    await safeAuditFailure(deps.repo, ctx, 'REGISTRATION_FAILED', 'VALIDATION_ERROR');
    throw new RegistrationServiceError(
      400,
      'VALIDATION_ERROR',
      'Passkey registration payload is invalid. Please try again.',
    );
  }

  const { challengeId, friendlyName, response } = parsed.data;
  const challengeRow = await deps.repo.consumeSignupChallenge(challengeId);
  if (
    !challengeRow ||
    !challengeRow.pendingHandle ||
    !challengeRow.pendingDisplayName ||
    !challengeRow.webauthnUserId
  ) {
    await safeAuditFailure(deps.repo, ctx, 'REGISTRATION_FAILED', 'CHALLENGE_INVALID_OR_EXPIRED');
    throw new RegistrationServiceError(
      400,
      'REGISTRATION_FAILED',
      'Passkey registration could not be verified. Please start a new passkey prompt.',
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
    await safeAuditFailure(deps.repo, ctx, 'REGISTRATION_FAILED', 'WEBAUTHN_VERIFICATION_ERROR');
    throw new RegistrationServiceError(
      400,
      'REGISTRATION_FAILED',
      'Passkey registration could not be verified. Please start a new passkey prompt.',
    );
  }

  if (!verification.verified || !verification.registrationInfo) {
    await safeAuditFailure(deps.repo, ctx, 'REGISTRATION_FAILED', 'WEBAUTHN_NOT_VERIFIED');
    throw new RegistrationServiceError(
      400,
      'REGISTRATION_FAILED',
      'Passkey registration could not be verified. Please start a new passkey prompt.',
    );
  }

  const { registrationInfo } = verification;
  if (!registrationInfo.userVerified) {
    await safeAuditFailure(deps.repo, ctx, 'REGISTRATION_FAILED', 'USER_VERIFICATION_MISSING');
    throw new RegistrationServiceError(
      400,
      'REGISTRATION_FAILED',
      'User verification on your device is required to create a passkey.',
    );
  }

  try {
    return await deps.repo.persistVerifiedRegistration({
      handle: challengeRow.pendingHandle,
      displayName: challengeRow.pendingDisplayName,
      webauthnUserId: challengeRow.webauthnUserId,
      credentialId: registrationInfo.credential.id,
      publicKey: Buffer.from(registrationInfo.credential.publicKey),
      signCount: registrationInfo.credential.counter,
      transports: registrationInfo.credential.transports ?? response.response.transports ?? [],
      backupEligible: registrationInfo.credentialDeviceType === 'multiDevice',
      backedUp: registrationInfo.credentialBackedUp,
      deviceType: registrationInfo.credentialDeviceType,
      authenticatorAttachment: response.authenticatorAttachment ?? null,
      aaguid: registrationInfo.aaguid,
      friendlyName: friendlyName ?? 'Passkey',
      requestId: ctx.requestId,
      ipHmac: ctx.ipHmac,
    });
  } catch (error) {
    const reasonCode =
      error instanceof RegistrationConflictError ? 'REGISTRATION_CONFLICT' : 'PERSISTENCE_FAILED';
    await safeAuditFailure(deps.repo, ctx, 'REGISTRATION_FAILED', reasonCode);

    // Generic error preserves anti-enumeration and avoids leaking SQL constraints.
    throw new RegistrationServiceError(
      400,
      'REGISTRATION_FAILED',
      'Unable to complete passkey registration. Please try again or use a different passkey.',
    );
  }
}
