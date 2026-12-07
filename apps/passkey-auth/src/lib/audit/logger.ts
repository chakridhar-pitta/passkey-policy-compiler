export type AuditOutcome = 'success' | 'failure' | 'blocked';

export interface SafeAuditEventInput {
  userId?: string | null;
  eventType: string;
  outcome: AuditOutcome;
  credentialId?: string | null;
  sessionId?: string | null;
  requestId: string;
  ipHmac: string;
  metadata?: Record<string, string | number | boolean | null>;
}

const FORBIDDEN_METADATA_KEY =
  /token|challenge|secret|password|private|signature|public_?key|attestation|client_?data|authenticator_?data|recovery_?code|code_?hash|email|handle|cookie|authorization|credential_?id|raw_?id/i;

const EMAIL_VALUE_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

/**
 * Strips sensitive keys and PII patterns from audit metadata before persistence.
 */
export function sanitizeAuditMetadata(
  metadata: Record<string, string | number | boolean | null> | undefined,
): Record<string, string | number | boolean | null> {
  if (!metadata) {
    return {};
  }

  const safe: Record<string, string | number | boolean | null> = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (!FORBIDDEN_METADATA_KEY.test(key)) {
      safe[key] =
        typeof value === 'string' ? value.replace(EMAIL_VALUE_PATTERN, '[REDACTED_EMAIL]') : value;
    }
  }
  return safe;
}
