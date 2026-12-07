import { getCompilerDb } from '../../db/index.ts';

export interface CompilerRateLimitPolicy {
  readonly action: string;
  readonly maxAttempts: number;
  readonly windowSeconds: number;
  readonly blockSeconds: number;
}

export interface CompilerRateLimitResult {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly resetAtEpochSeconds: number;
  readonly retryAfterSeconds: number;
}

export interface CompilerRateLimitStore {
  consume(
    bucketKey: string,
    actorId: string,
    policy: CompilerRateLimitPolicy,
    now: Date,
  ): Promise<CompilerRateLimitResult>;
}

export const COMPILE_RATE_LIMIT: CompilerRateLimitPolicy = {
  action: 'compiler_execute',
  maxAttempts: 20,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const ARTIFACT_EXPORT_RATE_LIMIT: CompilerRateLimitPolicy = {
  action: 'artifact_export',
  maxAttempts: 30,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const PASSWORD_EVALUATE_RATE_LIMIT: CompilerRateLimitPolicy = {
  action: 'pipeline_evaluate',
  maxAttempts: 30,
  windowSeconds: 60,
  blockSeconds: 60,
};

export const BENCHMARK_JOB_RATE_LIMIT: CompilerRateLimitPolicy = {
  action: 'benchmark_start',
  maxAttempts: 3,
  windowSeconds: 900,
  blockSeconds: 900,
};

export function buildRateLimitHeaders(result: CompilerRateLimitResult): Record<string, string> {
  const headers: Record<string, string> = {
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Reset': String(result.resetAtEpochSeconds),
  };
  if (!result.allowed && result.retryAfterSeconds > 0) {
    headers['Retry-After'] = String(result.retryAfterSeconds);
  }
  return headers;
}

export const postgresCompilerRateLimiter: CompilerRateLimitStore = {
  async consume(
    bucketKey: string,
    actorId: string,
    policy: CompilerRateLimitPolicy,
    now: Date,
  ): Promise<CompilerRateLimitResult> {
    const db = await getCompilerDb();
    const nextExpiresAt = new Date(now.getTime() + policy.windowSeconds * 1000);
    const nextBlockedUntil = new Date(now.getTime() + policy.blockSeconds * 1000);

    const res = await db.query<{
      attempt_count: number;
      expires_at: string | Date;
      blocked_until: string | Date | null;
    }>(
      `INSERT INTO compiler_rate_limit_events
         (bucket_key, action, actor_id, attempt_count, window_start, expires_at, blocked_until, updated_at)
       VALUES ($1, $2, $3, 1, $4, $5, NULL, $4)
       ON CONFLICT (bucket_key) DO UPDATE SET
         attempt_count = CASE
           WHEN compiler_rate_limit_events.blocked_until IS NOT NULL
                AND compiler_rate_limit_events.blocked_until > $4 THEN compiler_rate_limit_events.attempt_count
           WHEN compiler_rate_limit_events.expires_at <= $4 THEN 1
           ELSE compiler_rate_limit_events.attempt_count + 1
         END,
         window_start = CASE
           WHEN compiler_rate_limit_events.blocked_until IS NOT NULL
                AND compiler_rate_limit_events.blocked_until > $4 THEN compiler_rate_limit_events.window_start
           WHEN compiler_rate_limit_events.expires_at <= $4 THEN $4
           ELSE compiler_rate_limit_events.window_start
         END,
         expires_at = CASE
           WHEN compiler_rate_limit_events.blocked_until IS NOT NULL
                AND compiler_rate_limit_events.blocked_until > $4 THEN compiler_rate_limit_events.expires_at
           WHEN compiler_rate_limit_events.expires_at <= $4 THEN $5
           ELSE compiler_rate_limit_events.expires_at
         END,
         blocked_until = CASE
           WHEN compiler_rate_limit_events.blocked_until IS NOT NULL
                AND compiler_rate_limit_events.blocked_until > $4 THEN compiler_rate_limit_events.blocked_until
           WHEN compiler_rate_limit_events.expires_at <= $4 THEN NULL
           WHEN compiler_rate_limit_events.attempt_count + 1 > $7 THEN $6
           ELSE NULL
         END,
         updated_at = $4
       RETURNING attempt_count, expires_at, blocked_until`,
      [bucketKey, policy.action, actorId, now, nextExpiresAt, nextBlockedUntil, policy.maxAttempts],
    );

    const row = res.rows[0];
    if (!row) {
      throw new Error('Failed to evaluate compiler rate limit state.');
    }

    const blockedUntil = row.blocked_until ? new Date(row.blocked_until) : null;
    const expiresAt = new Date(row.expires_at);
    const isBlocked =
      (blockedUntil !== null && blockedUntil.getTime() > now.getTime()) ||
      Number(row.attempt_count) > policy.maxAttempts;
    const resetTarget =
      isBlocked && blockedUntil && blockedUntil.getTime() > now.getTime()
        ? blockedUntil
        : expiresAt;
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((resetTarget.getTime() - now.getTime()) / 1000),
    );

    return {
      allowed: !isBlocked,
      limit: policy.maxAttempts,
      remaining: isBlocked ? 0 : Math.max(0, policy.maxAttempts - Number(row.attempt_count)),
      resetAtEpochSeconds: Math.ceil(resetTarget.getTime() / 1000),
      retryAfterSeconds: isBlocked ? retryAfterSeconds : 0,
    };
  },
};
