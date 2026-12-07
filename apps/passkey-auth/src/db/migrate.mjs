import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { drizzle } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import pg from 'pg';

const MIGRATION_ADVISORY_LOCK_ID = 74281903;

/**
 * Applies pending additive SQL migrations tracked in Drizzle's `__drizzle_migrations` table
 * under a PostgreSQL advisory lock. Never drops, truncates, or resets existing user data.
 */
export async function runPostgreSqlMigrations(options = {}) {
  const databaseUrl = options.databaseUrl ?? process.env.DATABASE_URL ?? '';
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required before running database migrations.');
  }

  const parsedUrl = new URL(databaseUrl);
  if (parsedUrl.protocol !== 'postgres:' && parsedUrl.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use the postgres:// or postgresql:// protocol.');
  }

  const migrationsFolder = path.resolve(
    options.migrationsFolder ?? path.join(process.cwd(), 'drizzle'),
  );
  if (!fs.existsSync(migrationsFolder)) {
    throw new Error(`Migrations directory not found: ${migrationsFolder}`);
  }

  const pool = new pg.Pool({
    connectionString: databaseUrl,
    max: 2,
    connectionTimeoutMillis: 10_000,
  });

  const client = await pool.connect();
  let lockAcquired = false;

  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_ADVISORY_LOCK_ID]);
    lockAcquired = true;

    const db = drizzle(client);
    await migrate(db, { migrationsFolder });
    return { status: 'migrated', migrationsFolder };
  } finally {
    if (lockAcquired) {
      await client
        .query('SELECT pg_advisory_unlock($1)', [MIGRATION_ADVISORY_LOCK_ID])
        .catch(() => {});
    }
    client.release();
    await pool.end();
  }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  runPostgreSqlMigrations()
    .then((res) => {
      console.info(
        JSON.stringify({
          timestamp: new Date().toISOString(),
          level: 'info',
          service: 'passkey-auth',
          event: 'DB_MIGRATIONS_APPLIED',
          migrationsFolder: res.migrationsFolder,
        }),
      );
      process.exit(0);
    })
    .catch((error) => {
      console.error(
        JSON.stringify({
          timestamp: new Date().toISOString(),
          level: 'error',
          service: 'passkey-auth',
          event: 'DB_MIGRATIONS_FAILED',
          errorName: error instanceof Error ? error.name : 'MigrationError',
          message: error instanceof Error ? error.message : 'Unknown migration failure',
        }),
      );
      process.exit(1);
    });
}
