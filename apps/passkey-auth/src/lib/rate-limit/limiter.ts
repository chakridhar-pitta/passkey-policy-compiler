import { sql } from 'drizzle-orm';
import { getDb } from '../../db/index.ts';
import { rateLimitEvents } from '../../db/schema.ts';

export interface RateLimitPolicy {
  action: string;
  maxAttempts: number;
  windowSeconds: number;
  blockSeconds: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
  retryAfterSeconds: number;
}

export interface RateLimitStore {
  consume(
    bucketKey: string,
    actorHash: string,
    policy: RateLimitPolicy,
    now: Date,
  ): Promise<RateLimitResult>;
}

export const LOGIN_OPTIONS_RATE_LIMIT: RateLimitPolicy = {
  action: 'login_options',
  maxAttempts: 20,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const LOGIN_VERIFY_RATE_LIMIT: RateLimitPolicy = {
  action: 'login_verify',
  maxAttempts: 10,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const STEP_UP_RATE_LIMIT: RateLimitPolicy = {
  action: 'step_up',
  maxAttempts: 15,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const CREDENTIALS_MUTATE_RATE_LIMIT: RateLimitPolicy = {
  action: 'credentials_mutate',
  maxAttempts: 20,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const LOGOUT_ALL_RATE_LIMIT: RateLimitPolicy = {
  action: 'logout_all',
  maxAttempts: 10,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const RECOVERY_REGENERATE_RATE_LIMIT: RateLimitPolicy = {
  action: 'recovery_regenerate',
  maxAttempts: 5,
  windowSeconds: 3600,
  blockSeconds: 3600,
};

export const RECOVERY_REDEEM_IP_RATE_LIMIT: RateLimitPolicy = {
  action: 'recovery_redeem_ip',
  maxAttempts: 5,
  windowSeconds: 900,
  blockSeconds: 900,
};

export const RECOVERY_REDEEM_HANDLE_RATE_LIMIT: RateLimitPolicy = {
  action: 'recovery_redeem_handle',
  maxAttempts: 5,
  windowSeconds: 3600,
  blockSeconds: 3600,
};

export function buildRateLimitHeaders(result: RateLimitResult): Record<string, string> {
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

export const drizzleRateLimitStore: RateLimitStore = {
  async consume(bucketKey, actorHash, policy, now): Promise<RateLimitResult> {
    const db = await getDb();
    const windowMs = policy.windowSeconds * 1000;
    const blockMs = policy.blockSeconds * 1000;
    const nextExpiresAt = new Date(now.getTime() + windowMs);
    const nextBlockedUntil = new Date(now.getTime() + blockMs);

    const [row] = await db
      .insert(rateLimitEvents)
      .values({
        bucketKey,
        action: policy.action,
        actorHash,
        attemptCount: 1,
        windowStart: now,
        expiresAt: nextExpiresAt,
        blockedUntil: null,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: rateLimitEvents.bucketKey,
        set: {
          attemptCount: sql`CASE
            WHEN ${rateLimitEvents.blockedUntil} IS NOT NULL AND ${rateLimitEvents.blockedUntil} > ${now} THEN ${rateLimitEvents.attemptCount}
            WHEN ${rateLimitEvents.expiresAt} <= ${now} THEN 1
            ELSE ${rateLimitEvents.attemptCount} + 1
          END`,
          windowStart: sql`CASE
            WHEN ${rateLimitEvents.blockedUntil} IS NOT NULL AND ${rateLimitEvents.blockedUntil} > ${now} THEN ${rateLimitEvents.windowStart}
            WHEN ${rateLimitEvents.expiresAt} <= ${now} THEN ${now}
            ELSE ${rateLimitEvents.windowStart}
          END`,
          expiresAt: sql`CASE
            WHEN ${rateLimitEvents.blockedUntil} IS NOT NULL AND ${rateLimitEvents.blockedUntil} > ${now} THEN ${rateLimitEvents.expiresAt}
            WHEN ${rateLimitEvents.expiresAt} <= ${now} THEN ${nextExpiresAt}
            ELSE ${rateLimitEvents.expiresAt}
          END`,
          blockedUntil: sql`CASE
            WHEN ${rateLimitEvents.blockedUntil} IS NOT NULL AND ${rateLimitEvents.blockedUntil} > ${now} THEN ${rateLimitEvents.blockedUntil}
            WHEN ${rateLimitEvents.expiresAt} <= ${now} THEN NULL
            WHEN ${rateLimitEvents.attemptCount} + 1 > ${policy.maxAttempts} THEN ${nextBlockedUntil}
            ELSE NULL
          END`,
          updatedAt: now,
        },
      })
      .returning({
        attemptCount: rateLimitEvents.attemptCount,
        expiresAt: rateLimitEvents.expiresAt,
        blockedUntil: rateLimitEvents.blockedUntil,
      });

    if (!row) {
      throw new Error('Failed to evaluate rate limit state.');
    }

    const isBlocked =
      (row.blockedUntil !== null && row.blockedUntil.getTime() > now.getTime()) ||
      row.attemptCount > policy.maxAttempts;
    const resetTarget =
      isBlocked && row.blockedUntil && row.blockedUntil.getTime() > now.getTime()
        ? row.blockedUntil
        : row.expiresAt;
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((resetTarget.getTime() - now.getTime()) / 1000),
    );

    return {
      allowed: !isBlocked,
      limit: policy.maxAttempts,
      remaining: isBlocked ? 0 : Math.max(0, policy.maxAttempts - row.attemptCount),
      resetAtEpochSeconds: Math.ceil(resetTarget.getTime() / 1000),
      retryAfterSeconds: isBlocked ? retryAfterSeconds : 0,
    };
  },
};
