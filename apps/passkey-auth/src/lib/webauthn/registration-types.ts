import type {
  AuthenticatorAttachment,
  AuthenticatorTransport,
  CredentialDeviceType,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { z } from 'zod';
import type { SafeAuditEventInput } from '../audit/logger.ts';

export const registerOptionsRequestSchema = z.object({
  email: z
    .string()
    .trim()
    .min(3, 'A valid email address is required.')
    .max(254, 'Email address is too long.')
    .email('Please enter a valid email address.')
    .transform((value) => value.toLowerCase()),
  displayName: z
    .string()
    .trim()
    .min(1, 'Display name is required.')
    .max(64, 'Display name must be 64 characters or fewer.'),
});

const base64UrlStringSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/, 'Invalid Base64URL encoding');

const transportSchema = z.enum(['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb']);

export const registrationResponseSchema: z.ZodType<RegistrationResponseJSON> = z.object({
  id: base64UrlStringSchema,
  rawId: base64UrlStringSchema,
  type: z.literal('public-key'),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  clientExtensionResults: z.object({}).passthrough(),
  response: z.object({
    clientDataJSON: base64UrlStringSchema,
    attestationObject: base64UrlStringSchema,
    authenticatorData: base64UrlStringSchema.optional(),
    transports: z.array(transportSchema).optional(),
    publicKeyAlgorithm: z.number().int().optional(),
    publicKey: base64UrlStringSchema.optional(),
  }),
}) as unknown as z.ZodType<RegistrationResponseJSON>;

export const registerVerifyRequestSchema = z.object({
  challengeId: z.string().uuid('Invalid registration challenge identifier.'),
  friendlyName: z
    .string()
    .trim()
    .min(1, 'Passkey name cannot be empty.')
    .max(64, 'Passkey name must be 64 characters or fewer.')
    .optional(),
  response: registrationResponseSchema,
});

export interface ExistingCredentialRef {
  credentialId: string;
  transports: AuthenticatorTransport[];
}

export interface StoredSignupChallenge {
  id: string;
  challenge: string;
  ceremonyType: string;
  pendingHandle: string | null;
  pendingDisplayName: string | null;
  webauthnUserId: string | null;
  expiresAt: Date;
  consumedAt: Date | null;
}

export interface CreateSignupChallengeInput {
  challenge: string;
  pendingHandle: string;
  pendingDisplayName: string;
  webauthnUserId: string;
  expiresAt: Date;
}

export interface PersistRegistrationInput {
  handle: string;
  displayName: string;
  webauthnUserId: string;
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
  requestId: string;
  ipHmac: string;
}

export interface PersistedRegistrationResult {
  user: {
    id: string;
    email: string;
    displayName: string;
  };
  credential: {
    id: string;
    credentialId: string;
    friendlyName: string;
    deviceType: CredentialDeviceType;
    backupEligible: boolean;
    backedUp: boolean;
  };
}

export class RegistrationConflictError extends Error {
  constructor(message = 'Unable to complete passkey registration.') {
    super(message);
    this.name = 'RegistrationConflictError';
  }
}

export interface RegistrationRepository {
  findExistingAccountByHandle(handle: string): Promise<{
    webauthnUserId: string;
    credentials: ExistingCredentialRef[];
  } | null>;
  createSignupChallenge(input: CreateSignupChallengeInput): Promise<{ id: string }>;
  consumeSignupChallenge(challengeId: string): Promise<StoredSignupChallenge | null>;
  persistVerifiedRegistration(
    input: PersistRegistrationInput,
  ): Promise<PersistedRegistrationResult>;
  recordAuditEvent(event: SafeAuditEventInput): Promise<void>;
}
