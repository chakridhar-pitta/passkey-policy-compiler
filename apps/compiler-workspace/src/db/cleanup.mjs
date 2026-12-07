import { Pool } from 'pg';
import { purgeStaleCompilerResources } from '../lib/compiler/cleanup.ts';
import { logCompilerSecurityEvent } from '../lib/security/logger.ts';

function validateDatabaseUrl(raw) {
  const value = String(raw ?? '').trim();
  if (!value) {
    throw new Error('DATABASE_URL environment variable is required.');
  }
  const parsed = new URL(value);
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use postgres:// or postgresql:// scheme.');
  }
  return value;
}

async function runCliCleanup() {
  const connectionString = validateDatabaseUrl(process.env.DATABASE_URL);
  const pool = new Pool({
    connectionString,
    max: 2,
    idleTimeoutMillis: 5_000,
    connectionTimeoutMillis: 3_000,
  });

  try {
    const summary = await purgeStaleCompilerResources({
      db: pool,
      ...(process.env.COMPILER_STORAGE_DIR
        ? { storageDir: process.env.COMPILER_STORAGE_DIR }
        : {}),
    });
    logCompilerSecurityEvent('info', 'COMPILER_CLI_CLEANUP_DONE', { ...summary });
  } finally {
    await pool.end().catch(() => {});
  }
}

runCliCleanup()
  .then(() => {
    process.exit(0);
  })
  .catch((error) => {
    logCompilerSecurityEvent('error', 'COMPILER_CLI_CLEANUP_FAILED', {
      errorName: error instanceof Error ? error.name : 'UnknownError',
    });
    process.exit(1);
  });
