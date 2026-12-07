import fs from 'node:fs';
import path from 'node:path';
import { sql } from 'drizzle-orm';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { getEnv } from '../env.ts';
import * as schema from './schema.ts';

type DbInstance = NodePgDatabase<typeof schema>;

const globalForDb = globalThis as unknown as {
  __passkeyAuthPool?: Pool;
  __passkeyAuthDb?: DbInstance;
  __passkeyAuthDbPromise?: Promise<DbInstance>;
};

function getPool(): Pool {
  if (!globalForDb.__passkeyAuthPool) {
    const env = getEnv();
    globalForDb.__passkeyAuthPool = new Pool({
      connectionString: env.DATABASE_URL,
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 2_000,
    });
  }
  return globalForDb.__passkeyAuthPool;
}

async function initTestPgliteDb(dataDir: string): Promise<DbInstance> {
  const { PGlite } = await import('@electric-sql/pglite');
  const { drizzle: drizzlePglite } = await import('drizzle-orm/pglite');

  fs.mkdirSync(dataDir, { recursive: true });
  const client = new PGlite(dataDir);
  await client.waitReady;

  const checkRes = await client.query<{ exists: boolean }>(
    `SELECT EXISTS (
      SELECT 1 FROM information_schema.tables
      WHERE table_schema = 'public' AND table_name = 'users'
    ) AS exists`,
  );

  if (!checkRes.rows[0]?.exists) {
    const drizzleDir = path.resolve(process.cwd(), 'drizzle');
    const sqlFiles = fs
      .readdirSync(drizzleDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    for (const file of sqlFiles) {
      const migrationSql = fs.readFileSync(path.join(drizzleDir, file), 'utf8');
      const statements = migrationSql
        .split('--> statement-breakpoint')
        .map((stmt) => stmt.trim())
        .filter(Boolean);
      for (const stmt of statements) {
        await client.exec(stmt);
      }
    }
  }

  return drizzlePglite(client, { schema }) as unknown as DbInstance;
}

/**
 * Lazily initializes and returns the Drizzle PostgreSQL database instance.
 * Uses node-postgres in production/development; supports isolated PGlite in NODE_ENV=test
 * when PASSKEY_AUTH_TEST_PGLITE_DIR is explicitly configured for E2E testing.
 */
export async function getDb(): Promise<DbInstance> {
  if (globalForDb.__passkeyAuthDb) {
    return globalForDb.__passkeyAuthDb;
  }

  if (!globalForDb.__passkeyAuthDbPromise) {
    const env = getEnv();
    const testPgliteDir = process.env.PASSKEY_AUTH_TEST_PGLITE_DIR;
    if (env.NODE_ENV === 'test' && testPgliteDir) {
      globalForDb.__passkeyAuthDbPromise = initTestPgliteDb(testPgliteDir).then((instance) => {
        globalForDb.__passkeyAuthDb = instance;
        return instance;
      });
    } else {
      const instance = drizzle(getPool(), { schema });
      globalForDb.__passkeyAuthDb = instance;
      globalForDb.__passkeyAuthDbPromise = Promise.resolve(instance);
    }
  }

  return globalForDb.__passkeyAuthDbPromise;
}

/**
 * Verifies PostgreSQL reachability without throwing or leaking connection secrets.
 */
export async function checkDatabaseHealth(): Promise<'connected' | 'unavailable'> {
  try {
    const db = await getDb();
    await db.execute(sql`SELECT 1`);
    return 'connected';
  } catch {
    return 'unavailable';
  }
}

const REQUIRED_SCHEMA_TABLES = [
  'users',
  'webauthn_credentials',
  'recovery_codes',
  'webauthn_challenges',
  'opaque_sessions',
  'audit_events',
  'rate_limit_events',
] as const;

/**
 * Verifies both PostgreSQL connectivity and presence of all migrated core security tables.
 */
export async function checkDatabaseReadiness(): Promise<{
  database: 'connected' | 'unavailable';
  schema: 'ready' | 'not_ready';
}> {
  try {
    const db = await getDb();
    const res = await db.execute(
      sql`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`,
    );
    const present = new Set(
      (res.rows as Array<{ table_name?: unknown }>)
        .map((r) => r.table_name)
        .filter((name): name is string => typeof name === 'string'),
    );
    const allPresent = REQUIRED_SCHEMA_TABLES.every((t) => present.has(t));
    return {
      database: 'connected',
      schema: allPresent ? 'ready' : 'not_ready',
    };
  } catch {
    return { database: 'unavailable', schema: 'not_ready' };
  }
}
