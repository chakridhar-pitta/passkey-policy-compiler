import path from 'node:path';
import { z } from 'zod';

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
  ARTIFACT_SIGNING_SECRET: z
    .string()
    .min(32, 'ARTIFACT_SIGNING_SECRET must be at least 32 characters'),
  AUDIT_HASH_KEY: z.string().min(32, 'AUDIT_HASH_KEY must be at least 32 characters'),
  COMPILER_STORAGE_DIR: z.string().trim().optional(),
  COMPILER_BIN_PATH: z.string().trim().optional(),
  COMPILER_DATA_DIR: z.string().trim().optional(),
  SESSION_IDLE_TTL_SECONDS: z.coerce.number().int().min(60).max(86_400).default(900),
  SESSION_ABSOLUTE_TTL_SECONDS: z.coerce.number().int().min(300).max(604_800).default(28_800),
  RECENT_PASSKEY_MAX_AGE_SECONDS: z.coerce.number().int().min(60).max(1800).default(300),
});

export function parseAllowedOrigins(authOrigin: string, csv?: string): string[] {
  if (!csv || csv.trim().length === 0) {
    return [authOrigin];
  }
  return Array.from(
    new Set(
      csv
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean),
    ),
  );
}

export const compilerEnvSchema = rawEnvSchema.superRefine((data, ctx) => {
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
      message: 'AUTH_ORIGIN must not include path, trailing slash, query, or fragment',
    });
  }

  if (data.NODE_ENV === 'production') {
    if (parsedOrigin.protocol !== 'https:' || isLoopbackHost(parsedOrigin.hostname)) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ORIGIN'],
        message: 'Production deployments require a non-loopback https:// AUTH_ORIGIN',
      });
    }
    if (
      WEAK_SECRET_PATTERN.test(data.ARTIFACT_SIGNING_SECRET) ||
      /^(.)\1+$/.test(data.ARTIFACT_SIGNING_SECRET)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['ARTIFACT_SIGNING_SECRET'],
        message: 'Production requires a high-entropy random ARTIFACT_SIGNING_SECRET',
      });
    }
    if (WEAK_SECRET_PATTERN.test(data.AUDIT_HASH_KEY) || /^(.)\1+$/.test(data.AUDIT_HASH_KEY)) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUDIT_HASH_KEY'],
        message: 'Production requires a high-entropy random AUDIT_HASH_KEY',
      });
    }
    if (data.ARTIFACT_SIGNING_SECRET === data.AUDIT_HASH_KEY) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUDIT_HASH_KEY'],
        message: 'AUDIT_HASH_KEY and ARTIFACT_SIGNING_SECRET must be distinct secrets',
      });
    }
  }

  if (data.COMPILER_BIN_PATH && !path.isAbsolute(data.COMPILER_BIN_PATH)) {
    ctx.addIssue({
      code: 'custom',
      path: ['COMPILER_BIN_PATH'],
      message: 'COMPILER_BIN_PATH must be a fixed absolute executable path',
    });
  }

  if (data.SESSION_ABSOLUTE_TTL_SECONDS < data.SESSION_IDLE_TTL_SECONDS) {
    ctx.addIssue({
      code: 'custom',
      path: ['SESSION_ABSOLUTE_TTL_SECONDS'],
      message: 'SESSION_ABSOLUTE_TTL_SECONDS must be >= SESSION_IDLE_TTL_SECONDS',
    });
  }
});

export type CompilerEnv = z.infer<typeof compilerEnvSchema>;

let cachedEnv: CompilerEnv | null = null;

export function validateCompilerEnv(source: NodeJS.ProcessEnv = process.env): CompilerEnv {
  const result = compilerEnvSchema.safeParse(source);
  if (!result.success) {
    const details = result.error.issues
      .map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Invalid compiler-workspace environment configuration: ${details}`);
  }
  if (source === process.env) {
    cachedEnv = result.data;
  }
  return result.data;
}

export function getCompilerEnv(): CompilerEnv {
  return cachedEnv ?? validateCompilerEnv(process.env);
}
