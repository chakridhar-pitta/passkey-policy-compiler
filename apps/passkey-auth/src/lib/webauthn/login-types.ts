import type {
  AuthenticationResponseJSON,
  AuthenticatorTransport,
  CredentialDeviceType,
} from '@simplewebauthn/server';
import { z } from 'zod';
import type { SafeAuditEventInput } from '../audit/logger.ts';

export const loginOptionsRequestSchema = z
  .object({
    email: z
      .string()
      .trim()
      .min(3)
      .max(254)
      .email()
      .transform((value) => value.toLowerCase())
      .optional(),
  })
  .default({});

const base64UrlStringSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/, 'Invalid Base64URL encoding');

export const authenticationResponseSchema: z.ZodType<AuthenticationResponseJSON> = z.object({
  id: base64UrlStringSchema,
  rawId: base64UrlStringSchema,
  type: z.literal('public-key'),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  clientExtensionResults: z.object({}).passthrough(),
  response: z.object({
    clientDataJSON: base64UrlStringSchema,
    authenticatorData: base64UrlStringSchema,
    signature: base64UrlStringSchema,
    userHandle: base64UrlStringSchema.optional(),
  }),
}) as unknown as z.ZodType<AuthenticationResponseJSON>;

export const loginVerifyRequestSchema = z.object({
  challengeId: z.string().uuid('Invalid authentication challenge identifier.'),
  response: authenticationResponseSchema,
});

export interface StoredLoginChallenge {
  id: string;
  challenge: string;
  ceremonyType: string;
  userId: string | null;
  expiresAt: Date;
  consumedAt: Date | null;
}

export interface StoredCredentialWithUser {
  credentialRecordId: string;
  credentialId: string;
  publicKey: Buffer;
  signCount: number;
  transports: AuthenticatorTransport[];
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  user: {
    id: string;
    handle: string;
    displayName: string;
    webauthnUserId: string;
    status: string;
  };
}

export interface CompleteLoginInput {
  credentialRecordId: string;
  userId: string;
  nextSignCount: number;
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  priorTokenHash: string | null;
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

export interface LoginRepository {
  findActiveCredentialsByHandle(
    handle: string,
  ): Promise<{ id: string; transports: AuthenticatorTransport[] }[]>;
  createLoginChallenge(input: { challenge: string; expiresAt: Date }): Promise<{ id: string }>;
  consumeLoginChallenge(challengeId: string, now: Date): Promise<StoredLoginChallenge | null>;
  findActiveCredentialById(credentialId: string): Promise<StoredCredentialWithUser | null>;
  completeAuthenticatedLogin(input: CompleteLoginInput): Promise<{ sessionId: string }>;
  recordAuditEvent(event: SafeAuditEventInput): Promise<void>;
}
