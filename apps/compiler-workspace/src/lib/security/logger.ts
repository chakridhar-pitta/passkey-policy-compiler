const SENSITIVE_KEY_PATTERN =
  /^(?:authorization|cookie|set-cookie|token|token_?hash|raw_?token|session_?token|secret|signing_?secret|pepper|password|challenge|signature|sig|dsl_?source|generated_?cpp|private_?key|public_?key|attestation|email|handle|database_?url)$/i;

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const DSN_PATTERN = /postgres(?:ql)?:\/\/[^\s"']+/gi;
const ABS_PATH_PATTERN = /(?:[A-Za-z]:\\|\/(?:home|Users|var|etc|app)\/)[^\s"']+/g;

export function redactCompilerLogValue(value: unknown, keyHint?: string): unknown {
  if (keyHint && SENSITIVE_KEY_PATTERN.test(keyHint)) {
    return '[REDACTED]';
  }
  if (typeof value === 'string') {
    return value
      .replace(DSN_PATTERN, '[REDACTED_DSN]')
      .replace(EMAIL_PATTERN, '[REDACTED_EMAIL]')
      .replace(ABS_PATH_PATTERN, '[REDACTED_PATH]');
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactCompilerLogValue(item));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactCompilerLogValue(v, k);
    }
    return out;
  }
  return value;
}

export function logCompilerSecurityEvent(
  level: 'info' | 'warn' | 'error',
  event: string,
  fields?: Record<string, unknown>,
): void {
  const sanitized = fields ? (redactCompilerLogValue(fields) as Record<string, unknown>) : {};
  const payload = JSON.stringify({
    timestamp: new Date().toISOString(),
    level,
    service: 'compiler-workspace',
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
