const SENSITIVE_KEY_PATTERN =
  /^(?:authorization|cookie|set-cookie|token|token_?hash|raw_?token|session_?token|secret|pepper|password|challenge|challenge_?str|signature|private_?key|public_?key|attestation|client_?data|authenticator_?data|recovery_?code|code_?hash|email|handle|user_?handle|credential_?id|raw_?id|database_?url)$/i;

const EMAIL_VALUE_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const DSN_VALUE_PATTERN = /postgres(?:ql)?:\/\/[^\s"']+/gi;

/**
 * Redacts credentials, tokens, challenges, raw assertions, email addresses, and DSNs from log payloads.
 */
export function redactLogValue(value: unknown, keyHint?: string): unknown {
  if (keyHint && SENSITIVE_KEY_PATTERN.test(keyHint)) {
    return '[REDACTED]';
  }

  if (typeof value === 'string') {
    return value
      .replace(DSN_VALUE_PATTERN, '[REDACTED_DSN]')
      .replace(EMAIL_VALUE_PATTERN, '[REDACTED_EMAIL]');
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactLogValue(item));
  }

  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactLogValue(v, k);
    }
    return out;
  }

  return value;
}

export type StructuredLogLevel = 'info' | 'warn' | 'error';

/**
 * Emits a single-line structured JSON security log with automatic field/value redaction.
 */
export function logSecurityEvent(
  level: StructuredLogLevel,
  event: string,
  fields?: Record<string, unknown>,
): void {
  const sanitized = fields ? (redactLogValue(fields) as Record<string, unknown>) : {};
  const payload = JSON.stringify({
    timestamp: new Date().toISOString(),
    level,
    service: 'passkey-auth',
    event,
    ...sanitized,
  });

  if (level === 'error') {
    console.error(payload);
  } else if (level === 'warn') {
    console.warn(payload);
  } else {
    console.info(payload);
  }
}
