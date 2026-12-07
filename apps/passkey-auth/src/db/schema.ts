import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  customType,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';

const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType() {
    return 'bytea';
  },
});

/**
 * 1. Users table — passwordless accounts identified by UUID and opaque WebAuthn userHandle.
 */
export const users = pgTable(
  'users',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    handle: text('handle').notNull().unique(),
    webauthnUserId: text('webauthn_user_id').notNull().unique(),
    displayName: text('display_name').notNull(),
    status: text('status').notNull().default('active'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('users_status_idx').on(table.status),
    check('users_status_check', sql`${table.status} IN ('active', 'locked', 'deleted')`),
    check('users_webauthn_user_id_b64url_check', sql`${table.webauthnUserId} ~ '^[A-Za-z0-9_-]+$'`),
  ],
);

/**
 * 2. WebAuthn credentials table — public-key credentials only (never private keys or biometrics).
 */
export const webauthnCredentials = pgTable(
  'webauthn_credentials',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    credentialId: text('credential_id').notNull().unique(),
    publicKey: bytea('public_key').notNull(),
    signCount: bigint('sign_count', { mode: 'number' }).notNull().default(0),
    transports: text('transports').array().notNull().default([]),
    backupEligible: boolean('backup_eligible').notNull().default(false),
    backedUp: boolean('backed_up').notNull().default(false),
    deviceType: text('device_type').notNull(),
    authenticatorAttachment: text('authenticator_attachment'),
    aaguid: text('aaguid'),
    friendlyName: text('friendly_name').notNull().default('Passkey'),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('webauthn_credentials_user_id_idx').on(table.userId),
    index('webauthn_credentials_active_user_idx').on(table.userId, table.revokedAt),
    index('webauthn_credentials_revoked_cleanup_idx').on(table.revokedAt),
    check('webauthn_credentials_b64url_check', sql`${table.credentialId} ~ '^[A-Za-z0-9_-]+$'`),
    check('webauthn_credentials_sign_count_check', sql`${table.signCount} >= 0`),
    check(
      'webauthn_credentials_device_type_check',
      sql`${table.deviceType} IN ('singleDevice', 'multiDevice')`,
    ),
    check(
      'webauthn_credentials_attachment_check',
      sql`${table.authenticatorAttachment} IS NULL OR ${table.authenticatorAttachment} IN ('platform', 'cross-platform')`,
    ),
  ],
);

/**
 * 3. Hashed one-time recovery codes — stores only keyed SHA-256 digests, never plaintext codes.
 */
export const recoveryCodes = pgTable(
  'recovery_codes',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    codeHash: text('code_hash').notNull().unique(),
    batchVersion: integer('batch_version').notNull().default(1),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    usedAt: timestamp('used_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('recovery_codes_user_batch_idx').on(table.userId, table.batchVersion),
    index('recovery_codes_expires_idx').on(table.expiresAt),
    index('recovery_codes_cleanup_idx').on(table.usedAt, table.revokedAt, table.expiresAt),
    check('recovery_codes_hash_len_check', sql`char_length(${table.codeHash}) >= 64`),
  ],
);

/**
 * 4. One-time WebAuthn ceremonies/challenges — short-lived, ceremony-scoped, atomically consumed.
 */
export const webauthnChallenges = pgTable(
  'webauthn_challenges',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    challenge: text('challenge').notNull().unique(),
    ceremonyType: text('ceremony_type').notNull(),
    userId: uuid('user_id').references(() => users.id, { onDelete: 'cascade' }),
    recoveryCodeId: uuid('recovery_code_id').references(() => recoveryCodes.id, {
      onDelete: 'set null',
    }),
    pendingHandle: text('pending_handle'),
    pendingDisplayName: text('pending_display_name'),
    webauthnUserId: text('webauthn_user_id'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    consumedAt: timestamp('consumed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('webauthn_challenges_user_ceremony_idx').on(table.userId, table.ceremonyType),
    index('webauthn_challenges_expires_idx').on(table.expiresAt),
    index('webauthn_challenges_cleanup_idx').on(table.consumedAt, table.expiresAt),
    check(
      'webauthn_challenges_ceremony_type_check',
      sql`${table.ceremonyType} IN ('signup', 'login', 'add_credential', 'step_up', 'recovery_enroll')`,
    ),
    check('webauthn_challenges_b64url_check', sql`${table.challenge} ~ '^[A-Za-z0-9_-]+$'`),
  ],
);

/**
 * 5. Opaque server-side sessions — stores only SHA-256 digests of 256-bit CSPRNG tokens.
 */
export const opaqueSessions = pgTable(
  'opaque_sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull().unique(),
    credentialId: uuid('credential_id').references(() => webauthnCredentials.id, {
      onDelete: 'set null',
    }),
    authTime: timestamp('auth_time', { withTimezone: true }).defaultNow().notNull(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    absoluteExpiresAt: timestamp('absolute_expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    ipHmac: text('ip_hmac').notNull(),
    userAgentHash: text('user_agent_hash').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('opaque_sessions_user_id_idx').on(table.userId),
    index('opaque_sessions_expires_idx').on(table.expiresAt),
    index('opaque_sessions_abs_expires_idx').on(table.absoluteExpiresAt),
    index('opaque_sessions_cleanup_idx').on(table.revokedAt, table.expiresAt),
    check('opaque_sessions_token_hash_len_check', sql`char_length(${table.tokenHash}) >= 64`),
  ],
);

/**
 * 6. Security audit events — append-only event log with pseudonymized network context.
 */
export const auditEvents = pgTable(
  'audit_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id').references(() => users.id, { onDelete: 'set null' }),
    eventType: text('event_type').notNull(),
    outcome: text('outcome').notNull(),
    credentialId: uuid('credential_id').references(() => webauthnCredentials.id, {
      onDelete: 'set null',
    }),
    sessionId: uuid('session_id').references(() => opaqueSessions.id, { onDelete: 'set null' }),
    requestId: text('request_id').notNull(),
    ipHmac: text('ip_hmac').notNull(),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('audit_events_user_created_idx').on(table.userId, table.createdAt),
    index('audit_events_type_created_idx').on(table.eventType, table.createdAt),
    index('audit_events_cleanup_idx').on(table.createdAt),
    check('audit_events_outcome_check', sql`${table.outcome} IN ('success', 'failure', 'blocked')`),
  ],
);

/**
 * 7. Rate-limit events — sliding-window counters & exponential backoff state.
 */
export const rateLimitEvents = pgTable(
  'rate_limit_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    bucketKey: text('bucket_key').notNull().unique(),
    action: text('action').notNull(),
    actorHash: text('actor_hash').notNull(),
    attemptCount: integer('attempt_count').notNull().default(1),
    windowStart: timestamp('window_start', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    blockedUntil: timestamp('blocked_until', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('rate_limit_events_action_window_idx').on(table.action, table.windowStart),
    index('rate_limit_events_expires_idx').on(table.expiresAt),
    index('rate_limit_events_cleanup_idx').on(table.blockedUntil, table.expiresAt),
    check('rate_limit_events_attempt_count_check', sql`${table.attemptCount} >= 0`),
  ],
);

/**
 * 8. Compiler workspace workspace authorization roles — strict default `'user'`, never `'admin'` by default.
 */
export const compilerUserRoles = pgTable(
  'compiler_user_roles',
  {
    userId: uuid('user_id')
      .primaryKey()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').notNull().default('user'),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [check('compiler_user_roles_role_check', sql`${table.role} IN ('user', 'admin')`)],
);
