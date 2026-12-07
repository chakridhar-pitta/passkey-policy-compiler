import { z } from 'zod';

const hostnameRegex =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const WEAK_SECRET_PATTERN =
  /^(?:dev-only-|test-only-|e2e-test-only-|integration-test-|changeme|placeholder|example|secret)/i;

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower === '127.0.0.1' ||
    lower === '[::1]' ||
    lower === '::1'
  );
}

const rawEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  AUTH_ORIGIN: z.string().trim().min(1, 'AUTH_ORIGIN is required'),
  AUTH_ALLOWED_ORIGINS: z.string().trim().optional(),
  AUTH_RP_ID: z
    .string()
    .trim()
    .toLowerCase()
    .regex(hostnameRegex, 'AUTH_RP_ID must be a valid lowercase hostname without protocol or port'),
  AUTH_RP_NAME: z.string().trim().min(1, 'AUTH_RP_NAME is required').max(64),
  DATABASE_URL: z
    .string()
    .trim()
    .min(1, 'DATABASE_URL is required')
    .refine((value) => {
      try {
        const parsed = new URL(value);
        return parsed.protocol === 'postgres:' || parsed.protocol === 'postgresql:';
      } catch {
        return false;
      }
    }, 'DATABASE_URL must be a valid postgres:// or postgresql:// URL'),
  RECOVERY_PEPPER: z.string().min(32, 'RECOVERY_PEPPER must be at least 32 characters'),
  AUDIT_HASH_KEY: z.string().min(32, 'AUDIT_HASH_KEY must be at least 32 characters'),
  TRUSTED_PROXY_COUNT: z.coerce.number().int().min(0).max(5).default(0),
  SESSION_IDLE_TTL_SECONDS: z.coerce.number().int().min(60).max(86_400).default(900),
  SESSION_ABSOLUTE_TTL_SECONDS: z.coerce.number().int().min(300).max(604_800).default(28_800),
});

export function parseAllowedOrigins(authOrigin: string, allowedOriginsCsv?: string): string[] {
  if (!allowedOriginsCsv || allowedOriginsCsv.trim().length === 0) {
    return [authOrigin];
  }
  const items = allowedOriginsCsv
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  return Array.from(new Set(items));
}

export const envSchema = rawEnvSchema.superRefine((data, ctx) => {
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(data.AUTH_ORIGIN);
  } catch {
    ctx.addIssue({
      code: 'custom',
      path: ['AUTH_ORIGIN'],
      message: 'AUTH_ORIGIN must be a valid absolute URL',
    });
    return;
  }

  if (parsedOrigin.origin !== data.AUTH_ORIGIN) {
    ctx.addIssue({
      code: 'custom',
      path: ['AUTH_ORIGIN'],
      message:
        'AUTH_ORIGIN must not contain a trailing slash, path, query, fragment, or credentials',
    });
  }

  if (data.NODE_ENV === 'production') {
    if (parsedOrigin.protocol !== 'https:') {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ORIGIN'],
        message: 'Production deployments require an https:// AUTH_ORIGIN',
      });
    }

    if (isLoopbackHost(parsedOrigin.hostname)) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ORIGIN'],
        message: 'Production deployments cannot use a loopback AUTH_ORIGIN',
      });
    }

    if (isLoopbackHost(data.AUTH_RP_ID)) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_RP_ID'],
        message: 'Production deployments cannot use localhost or loopback AUTH_RP_ID',
      });
    }

    if (WEAK_SECRET_PATTERN.test(data.RECOVERY_PEPPER) || /^(.)\1+$/.test(data.RECOVERY_PEPPER)) {
      ctx.addIssue({
        code: 'custom',
        path: ['RECOVERY_PEPPER'],
        message: 'Production deployments must use a high-entropy random RECOVERY_PEPPER',
      });
    }

    if (WEAK_SECRET_PATTERN.test(data.AUDIT_HASH_KEY) || /^(.)\1+$/.test(data.AUDIT_HASH_KEY)) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUDIT_HASH_KEY'],
        message: 'Production deployments must use a high-entropy random AUDIT_HASH_KEY',
      });
    }

    if (data.RECOVERY_PEPPER === data.AUDIT_HASH_KEY) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUDIT_HASH_KEY'],
        message: 'AUDIT_HASH_KEY and RECOVERY_PEPPER must be distinct cryptographic secrets',
      });
    }

    if (data.DATABASE_URL.includes('passkey_auth_dev_only')) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'Production deployments must not use development database credentials',
      });
    }
  } else {
    const isHttps = parsedOrigin.protocol === 'https:';
    const isLocalHttp = parsedOrigin.protocol === 'http:' && isLoopbackHost(parsedOrigin.hostname);

    if (!isHttps && !isLocalHttp) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ORIGIN'],
        message:
          'AUTH_ORIGIN must use https:// (or http://localhost / http://127.0.0.1 in dev/test)',
      });
    }
  }

  const originHost = parsedOrigin.hostname.toLowerCase();
  const rpId = data.AUTH_RP_ID;
  const rpMatchesOrigin = originHost === rpId || originHost.endsWith(`.${rpId}`);
  if (!rpMatchesOrigin) {
    ctx.addIssue({
      code: 'custom',
      path: ['AUTH_RP_ID'],
      message: `AUTH_RP_ID (${rpId}) must match AUTH_ORIGIN hostname (${originHost}) or a registrable parent domain`,
    });
  }

  const allowedOrigins = parseAllowedOrigins(data.AUTH_ORIGIN, data.AUTH_ALLOWED_ORIGINS);
  for (const candidate of allowedOrigins) {
    if (candidate.includes('*')) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ALLOWED_ORIGINS'],
        message: 'AUTH_ALLOWED_ORIGINS must contain exact origins without wildcards',
      });
      continue;
    }
    try {
      const url = new URL(candidate);
      if (url.origin !== candidate) {
        ctx.addIssue({
          code: 'custom',
          path: ['AUTH_ALLOWED_ORIGINS'],
          message: `AUTH_ALLOWED_ORIGINS entry "${candidate}" must not include paths or trailing slashes`,
        });
      }
      if (data.NODE_ENV === 'production' && url.protocol !== 'https:') {
        ctx.addIssue({
          code: 'custom',
          path: ['AUTH_ALLOWED_ORIGINS'],
          message: 'All AUTH_ALLOWED_ORIGINS entries must use https:// in production',
        });
      }
      const host = url.hostname.toLowerCase();
      if (host !== rpId && !host.endsWith(`.${rpId}`)) {
        ctx.addIssue({
          code: 'custom',
          path: ['AUTH_ALLOWED_ORIGINS'],
          message: `AUTH_ALLOWED_ORIGINS entry "${candidate}" does not match AUTH_RP_ID (${rpId})`,
        });
      }
    } catch {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ALLOWED_ORIGINS'],
        message: `AUTH_ALLOWED_ORIGINS contains invalid URL "${candidate}"`,
      });
    }
  }
  if (!allowedOrigins.includes(data.AUTH_ORIGIN)) {
    ctx.addIssue({
      code: 'custom',
      path: ['AUTH_ALLOWED_ORIGINS'],
      message: 'AUTH_ALLOWED_ORIGINS must include AUTH_ORIGIN',
    });
  }

  if (data.SESSION_ABSOLUTE_TTL_SECONDS < data.SESSION_IDLE_TTL_SECONDS) {
    ctx.addIssue({
      code: 'custom',
      path: ['SESSION_ABSOLUTE_TTL_SECONDS'],
      message:
        'SESSION_ABSOLUTE_TTL_SECONDS must be greater than or equal to SESSION_IDLE_TTL_SECONDS',
    });
  }
});

export type AppEnv = z.infer<typeof envSchema>;

let cachedEnv: AppEnv | null = null;

/**
 * Validates process.env against the strict Zod schema and caches the parsed config.
 * Throws an Error detailing all invalid or missing environment variables.
 */
export function validateEnv(source: NodeJS.ProcessEnv = process.env): AppEnv {
  const result = envSchema.safeParse(source);
  if (!result.success) {
    const details = result.error.issues
      .map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Invalid server environment configuration: ${details}`);
  }
  if (source === process.env) {
    cachedEnv = result.data;
  }
  return result.data;
}

/**
 * Returns the validated server environment configuration.
 */
export function getEnv(): AppEnv {
  if (cachedEnv) {
    return cachedEnv;
  }
  return validateEnv(process.env);
}
