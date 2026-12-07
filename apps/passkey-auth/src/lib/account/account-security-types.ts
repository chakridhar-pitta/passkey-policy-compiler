import type {
  AuthenticatorAttachment,
  AuthenticatorTransport,
  CredentialDeviceType,
} from '@simplewebauthn/server';
import { z } from 'zod';
import type { SafeAuditEventInput } from '../audit/logger.ts';
import type { SafeAuditEventSummary, SafeCredentialSummary } from '../account/account-queries.ts';
import {
  authenticationResponseSchema,
  type StoredCredentialWithUser,
  type StoredLoginChallenge,
} from '../webauthn/login-types.ts';
import {
  type ExistingCredentialRef,
  registrationResponseSchema,
} from '../webauthn/registration-types.ts';

export const STEP_UP_WINDOW_MS = 5 * 60 * 1000;

export const renamePasskeyRequestSchema = z.object({
  friendlyName: z
    .string()
    .trim()
    .min(1, 'Passkey name cannot be empty.')
    .max(64, 'Passkey name must be 64 characters or fewer.'),
});

export const addPasskeyOptionsRequestSchema = z
  .object({
    friendlyName: z
      .string()
      .trim()
      .min(1, 'Passkey name cannot be empty.')
      .max(64, 'Passkey name must be 64 characters or fewer.')
      .optional(),
  })
  .default({});

export const addPasskeyVerifyRequestSchema = z.object({
  challengeId: z.string().uuid('Invalid passkey enrollment challenge identifier.'),
  friendlyName: z
    .string()
    .trim()
    .min(1, 'Passkey name cannot be empty.')
    .max(64, 'Passkey name must be 64 characters or fewer.')
    .optional(),
  response: registrationResponseSchema,
});

export const stepUpVerifyRequestSchema = z.object({
  challengeId: z.string().uuid('Invalid verification challenge identifier.'),
  response: authenticationResponseSchema,
});

export const recoveryRedeemOptionsRequestSchema = z.object({
  email: z
    .string()
    .trim()
    .min(3, 'A valid email address is required.')
    .max(254, 'Email address is too long.')
    .email('Please enter a valid email address.')
    .transform((value) => value.toLowerCase()),
  recoveryCode: z
    .string()
    .trim()
    .min(16, 'Please enter a valid recovery code.')
    .max(64, 'Recovery code is too long.'),
});

export const recoveryRedeemVerifyRequestSchema = z.object({
  challengeId: z.string().uuid('Invalid recovery challenge identifier.'),
  friendlyName: z
    .string()
    .trim()
    .min(1, 'Passkey name cannot be empty.')
    .max(64, 'Passkey name must be 64 characters or fewer.')
    .optional(),
  response: registrationResponseSchema,
});

export interface AuthenticatedActor {
  userId: string;
  email: string;
  displayName: string;
  sessionId: string;
  authTime: Date;
}

export interface StoredAddOrRecoveryChallenge {
  id: string;
  challenge: string;
  ceremonyType: string;
  userId: string | null;
  recoveryCodeId: string | null;
  webauthnUserId: string | null;
  expiresAt: Date;
  consumedAt: Date | null;
}

export interface ActiveRecoveryCodeRecord {
  id: string;
  codeHash: string;
}

export interface UserWebAuthnProfile {
  id: string;
  handle: string;
  displayName: string;
  webauthnUserId: string;
  status: string;
  credentials: ExistingCredentialRef[];
}

export interface PersistAdditionalCredentialInput {
  userId: string;
  credentialId: string;
  publicKey: Buffer;
  signCount: number;
  transports: string[];
  backupEligible: boolean;
  backedUp: boolean;
  deviceType: CredentialDeviceType;
  authenticatorAttachment: AuthenticatorAttachment | null;
  aaguid: string;
  friendlyName: string;
  sessionId: string;
  requestId: string;
  ipHmac: string;
}

export interface CompleteStepUpInput {
  credentialRecordId: string;
  userId: string;
  nextSignCount: number;
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  priorSessionId: string;
  newTokenHash: string;
  authTime: Date;
  expiresAt: Date;
  absoluteExpiresAt: Date;
  ipHmac: string;
  userAgentHash: string;
  requestId: string;
  counterAnomaly?: {
    storedCounter: number;
    newCounter: number;
  };
}

export interface CompleteRecoveryRedeemInput {
  userId: string;
  recoveryCodeId: string;
  credentialId: string;
  publicKey: Buffer;
  signCount: number;
  transports: string[];
  backupEligible: boolean;
  backedUp: boolean;
  deviceType: CredentialDeviceType;
  authenticatorAttachment: AuthenticatorAttachment | null;
  aaguid: string;
  friendlyName: string;
  newTokenHash: string;
  authTime: Date;
  expiresAt: Date;
  absoluteExpiresAt: Date;
  ipHmac: string;
  userAgentHash: string;
  requestId: string;
}

export interface RecoveryCodeStatusView {
  remainingCount: number;
  batchVersion: number;
  lastGeneratedAt: string | null;
}

export type RemovePasskeyRepoResult =
  | { status: 'not_found' }
  | { status: 'last_credential_protected' }
  | { status: 'removed'; remainingPasskeys: number };

export type RedeemRecoveryRepoResult =
  | { status: 'code_unavailable' }
  | {
      status: 'redeemed';
      sessionId: string;
      credential: SafeCredentialSummary;
      remainingRecoveryCodes: number;
      revokedSessionsCount: number;
    };

export class AccountCredentialConflictError extends Error {
  constructor(message = 'This passkey is already registered.') {
    super(message);
    this.name = 'AccountCredentialConflictError';
  }
}

export interface AccountSecurityRepository {
  findUserWebAuthnProfileById(userId: string): Promise<UserWebAuthnProfile | null>;
  findUserWebAuthnProfileByHandle(handle: string): Promise<UserWebAuthnProfile | null>;
  listSafeCredentialsByUserId(userId: string): Promise<SafeCredentialSummary[]>;
  listSafeAuditEventsByUserId(userId: string, limit?: number): Promise<SafeAuditEventSummary[]>;
  renameCredentialForUser(input: {
    userId: string;
    credentialRowId: string;
    friendlyName: string;
    sessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<SafeCredentialSummary | null>;
  createUserBoundChallenge(input: {
    challenge: string;
    ceremonyType: 'step_up' | 'add_credential' | 'recovery_enroll';
    userId: string;
    webauthnUserId?: string;
    recoveryCodeId?: string;
    expiresAt: Date;
  }): Promise<{ id: string }>;
  consumeStepUpChallenge(
    challengeId: string,
    userId: string,
    now: Date,
  ): Promise<StoredLoginChallenge | null>;
  consumeAddCredentialChallenge(
    challengeId: string,
    userId: string,
    now: Date,
  ): Promise<StoredAddOrRecoveryChallenge | null>;
  consumeRecoveryEnrollChallenge(
    challengeId: string,
    now: Date,
  ): Promise<StoredAddOrRecoveryChallenge | null>;
  findActiveCredentialForUserById(
    credentialId: string,
    userId: string,
  ): Promise<StoredCredentialWithUser | null>;
  completeStepUpLogin(input: CompleteStepUpInput): Promise<{ sessionId: string }>;
  persistAdditionalCredential(
    input: PersistAdditionalCredentialInput,
  ): Promise<SafeCredentialSummary>;
  removeCredentialForUser(input: {
    userId: string;
    credentialRowId: string;
    sessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<RemovePasskeyRepoResult>;
  revokeOtherSessionsForUser(input: {
    userId: string;
    currentSessionId: string;
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<{ revokedCount: number }>;
  getRecoveryCodeStatus(userId: string, now: Date): Promise<RecoveryCodeStatusView>;
  replaceRecoveryCodesForUser(input: {
    userId: string;
    sessionId: string;
    codeHashes: string[];
    requestId: string;
    ipHmac: string;
    now: Date;
  }): Promise<{ batchVersion: number; remainingCount: number; generatedAt: Date }>;
  findActiveRecoveryCodesByUserId(userId: string, now: Date): Promise<ActiveRecoveryCodeRecord[]>;
  completeRecoveryRedeem(input: CompleteRecoveryRedeemInput): Promise<RedeemRecoveryRepoResult>;
  recordAuditEvent(event: SafeAuditEventInput): Promise<void>;
}

export interface StepUpCredentialRef {
  id: string;
  transports: AuthenticatorTransport[];
}
