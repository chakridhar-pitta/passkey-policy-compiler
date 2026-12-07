import crypto from 'node:crypto';

export const RECOVERY_CODE_COUNT = 10;
export const RECOVERY_CODE_CHAR_LENGTH = 20;

// Unambiguous 32-character Crockford-style alphabet (5 bits per character -> 100 bits per code).
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/**
 * Generates one human-readable, cryptographically random one-time recovery code.
 * Uses power-of-two masking on crypto.randomBytes (32 symbols -> 0..31) with zero modulo bias.
 */
export function generateRecoveryCodePlaintext(): string {
  const randomBytes = crypto.randomBytes(RECOVERY_CODE_CHAR_LENGTH);
  let chars = '';
  for (let i = 0; i < RECOVERY_CODE_CHAR_LENGTH; i += 1) {
    const byte = randomBytes[i] ?? 0;
    chars += RECOVERY_ALPHABET[byte & 31] ?? 'A';
  }
  return `${chars.slice(0, 5)}-${chars.slice(5, 10)}-${chars.slice(10, 15)}-${chars.slice(15, 20)}`;
}

/**
 * Generates a unique batch of fresh one-time recovery codes.
 */
export function generateRecoveryCodeBatch(count = RECOVERY_CODE_COUNT): string[] {
  const seen = new Set<string>();
  const batch: string[] = [];
  while (batch.length < count) {
    const code = generateRecoveryCodePlaintext();
    const canonical = normalizeRecoveryCode(code);
    if (!seen.has(canonical)) {
      seen.add(canonical);
      batch.push(code);
    }
  }
  return batch;
}

/**
 * Normalizes a user-submitted recovery code by removing formatting separators and uppercasing.
 */
export function normalizeRecoveryCode(rawInput: string): string {
  return rawInput
    .replace(/[\s-]+/g, '')
    .trim()
    .toUpperCase();
}

/**
 * Computes the keyed HMAC-SHA256 digest stored in PostgreSQL; plaintext codes are never persisted.
 */
export function hashRecoveryCode(rawInput: string, pepper: string): string {
  const canonical = normalizeRecoveryCode(rawInput);
  return crypto.createHmac('sha256', pepper).update(canonical).digest('hex');
}

/**
 * Constant-time comparison between a user-entered code and a persisted keyed digest.
 */
export function verifyRecoveryCodeHash(
  rawInput: string,
  expectedHashHex: string,
  pepper: string,
): boolean {
  const candidateHex = hashRecoveryCode(rawInput, pepper);
  const candidateBuf = Buffer.from(candidateHex, 'hex');
  const expectedBuf = Buffer.from(expectedHashHex, 'hex');
  if (candidateBuf.length === 0 || candidateBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(candidateBuf, expectedBuf);
}
