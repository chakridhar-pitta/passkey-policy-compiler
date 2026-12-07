import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { Pool } from 'pg';
import * as schema from './schema.ts';

const REQUIRED_TABLES = [
  'users',
  'webauthn_credentials',
  'webauthn_challenges',
  'opaque_sessions',
  'audit_events',
  'rate_limit_events',
  'recovery_codes',
] as const;

const FORBIDDEN_COLUMN_PATTERNS = [
  /password/i,
  /private_?key/i,
  /biometric/i,
  /raw_?(session_)?token/i,
  /plaintext_?code/i,
];

function verifyStaticSchema(): void {
  const tableExports = [
    schema.users,
    schema.webauthnCredentials,
    schema.webauthnChallenges,
    schema.opaqueSessions,
    schema.auditEvents,
    schema.rateLimitEvents,
    schema.recoveryCodes,
  ];

  const configs = tableExports.map((tbl) => getTableConfig(tbl));
  const tableNames = configs.map((cfg) => cfg.name);

  for (const required of REQUIRED_TABLES) {
    assert(tableNames.includes(required), `Missing required table '${required}'`);
  }

  for (const cfg of configs) {
    const colNames = cfg.columns.map((c) => c.name);
    for (const col of colNames) {
      for (const forbidden of FORBIDDEN_COLUMN_PATTERNS) {
        assert(!forbidden.test(col), `Forbidden column '${col}' detected in '${cfg.name}'`);
      }
    }
    const idCol = cfg.columns.find((c) => c.name === 'id');
    assert(idCol, `Table '${cfg.name}' must define an 'id' primary key`);
    assert.equal(idCol.dataType, 'string', `Table '${cfg.name}.id' must be UUID`);
    assert.equal(idCol.columnType, 'PgUUID', `Table '${cfg.name}.id' must use PgUUID`);
  }

  // Verify binary-safe credential storage & metadata on webauthn_credentials
  const credCfg = configs.find((c) => c.name === 'webauthn_credentials');
  assert(credCfg);
  const credCols = new Map(credCfg.columns.map((c) => [c.name, c]));
  for (const col of [
    'credential_id',
    'public_key',
    'sign_count',
    'transports',
    'backup_eligible',
    'backed_up',
    'device_type',
    'authenticator_attachment',
    'last_used_at',
    'friendly_name',
  ]) {
    assert(credCols.has(col), `webauthn_credentials missing '${col}'`);
  }
  assert.equal(credCols.get('public_key')?.getSQLType(), 'bytea');
  assert(credCfg.foreignKeys.length >= 1, 'webauthn_credentials must define FK to users');
  assert(credCfg.indexes.length >= 3, 'webauthn_credentials must define lookup & cleanup indexes');

  // Verify challenge ceremony state & expiration/cleanup indexes
  const challengeCfg = configs.find((c) => c.name === 'webauthn_challenges');
  assert(challengeCfg);
  const challengeCols = new Map(challengeCfg.columns.map((c) => [c.name, c]));
  for (const col of ['challenge', 'ceremony_type', 'expires_at', 'consumed_at', 'user_id']) {
    assert(challengeCols.has(col), `webauthn_challenges missing '${col}'`);
  }
  assert(
    challengeCfg.indexes.some((i) => i.config.name === 'webauthn_challenges_expires_idx'),
    'Missing webauthn_challenges expiration index',
  );
  assert(
    challengeCfg.indexes.some((i) => i.config.name === 'webauthn_challenges_cleanup_idx'),
    'Missing webauthn_challenges cleanup index',
  );

  // Verify hashed tokens & recovery codes
  const sessionCfg = configs.find((c) => c.name === 'opaque_sessions');
  assert(sessionCfg);
  assert(sessionCfg.columns.some((c) => c.name === 'token_hash' && c.isUnique));
  assert(sessionCfg.indexes.some((i) => i.config.name === 'opaque_sessions_cleanup_idx'));

  const recoveryCfg = configs.find((c) => c.name === 'recovery_codes');
  assert(recoveryCfg);
  assert(recoveryCfg.columns.some((c) => c.name === 'code_hash' && c.isUnique));
  assert(recoveryCfg.indexes.some((i) => i.config.name === 'recovery_codes_cleanup_idx'));

  console.log('[db:check] Static Drizzle schema invariants PASSED (7 tables verified).');
}

function verifyMigrationFiles(): void {
  const drizzleDir = path.resolve(process.cwd(), 'drizzle');
  assert(fs.existsSync(drizzleDir), `Migrations directory missing: ${drizzleDir}`);

  const sqlFiles = fs
    .readdirSync(drizzleDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  assert(sqlFiles.length >= 1, 'Expected at least one generated SQL migration in drizzle/');

  const journalPath = path.join(drizzleDir, 'meta', '_journal.json');
  assert(fs.existsSync(journalPath), 'Missing drizzle/meta/_journal.json');

  const combinedSql = sqlFiles
    .map((file) => fs.readFileSync(path.join(drizzleDir, file), 'utf8'))
    .join('\n');

  for (const table of REQUIRED_TABLES) {
    assert(
      combinedSql.includes(`CREATE TABLE "${table}"`),
      `Generated SQL missing CREATE TABLE "${table}"`,
    );
  }
  assert(combinedSql.includes('FOREIGN KEY'), 'Generated SQL missing FOREIGN KEY constraints');
  assert(combinedSql.includes('CREATE INDEX'), 'Generated SQL missing CREATE INDEX statements');
  assert(combinedSql.includes('UNIQUE('), 'Generated SQL missing UNIQUE constraints');

  console.log(
    `[db:check] Generated SQL migrations PASSED (${sqlFiles.join(', ')}; all 7 tables, FKs, UNIQUEs, and indexes present).`,
  );
}

async function verifyLivePostgres(): Promise<void> {
  const url = process.env.DATABASE_URL;
  if (!url) {
    throw new Error('DATABASE_URL must be set for --live PostgreSQL verification.');
  }

  const pool = new Pool({ connectionString: url, max: 1, connectionTimeoutMillis: 3_000 });
  try {
    const tablesRes = await pool.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`,
    );
    const liveTables = new Set(tablesRes.rows.map((r) => r.table_name));
    for (const required of REQUIRED_TABLES) {
      assert(liveTables.has(required), `Live PostgreSQL missing table '${required}'`);
    }

    const idxRes = await pool.query<{ indexname: string }>(
      `SELECT indexname FROM pg_indexes WHERE schemaname = 'public'`,
    );
    assert(
      idxRes.rows.length >= 14,
      `Expected >= 14 indexes in live DB, got ${idxRes.rows.length}`,
    );

    console.log(
      `[db:check] Live PostgreSQL schema verification PASSED (${REQUIRED_TABLES.length} tables, ${idxRes.rows.length} indexes).`,
    );
  } finally {
    await pool.end();
  }
}

async function main(): Promise<void> {
  verifyStaticSchema();
  verifyMigrationFiles();

  if (process.argv.includes('--live')) {
    await verifyLivePostgres();
  } else {
    console.log('[db:check] Skipped live PostgreSQL query (pass --live when DB is running).');
  }
}

main().catch((error: unknown) => {
  console.error('[db:check] FAILED:', error instanceof Error ? error.message : String(error));
  process.exit(1);
});
