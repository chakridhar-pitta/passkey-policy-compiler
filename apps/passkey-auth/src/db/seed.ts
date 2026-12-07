import crypto from 'node:crypto';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { z } from 'zod';
import * as schema from './schema.ts';

const seedEnvSchema = z.object({
  NODE_ENV: z.literal('development', {
    error: 'Refusing to run dev seed outside NODE_ENV=development',
  }),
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
});

/**
 * Safe development-only seed script.
 * Inserts a placeholder non-authenticated user and audit event.
 * Never creates credentials, recovery codes, challenges, or sessions.
 */
async function runSeed(): Promise<void> {
  const parsed = seedEnvSchema.safeParse(process.env);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Seed environment guard failed: ${details}`);
  }

  const pool = new Pool({
    connectionString: parsed.data.DATABASE_URL,
    max: 2,
    connectionTimeoutMillis: 3_000,
  });

  const db = drizzle(pool, { schema });

  try {
    const opaqueUserHandle = crypto.randomBytes(32).toString('base64url');
    const [insertedUser] = await db
      .insert(schema.users)
      .values({
        handle: 'dev-sample-user',
        webauthnUserId: opaqueUserHandle,
        displayName: 'Development Sample User',
        status: 'active',
      })
      .onConflictDoNothing({ target: schema.users.handle })
      .returning({ id: schema.users.id, handle: schema.users.handle });

    if (insertedUser) {
      await db.insert(schema.auditEvents).values({
        userId: insertedUser.id,
        eventType: 'DEV_SEED_APPLIED',
        outcome: 'success',
        requestId: crypto.randomUUID(),
        ipHmac: crypto.createHash('sha256').update('127.0.0.1:dev-seed').digest('hex'),
        metadata: {
          note: 'Development seed only; no WebAuthn credentials or opaque sessions created.',
        },
      });
      console.log(
        `[seed] Created development placeholder user '${insertedUser.handle}' (${insertedUser.id}).`,
      );
    } else {
      console.log("[seed] Development placeholder user 'dev-sample-user' already exists; skipped.");
    }
  } finally {
    await pool.end();
  }
}

runSeed().catch((error: unknown) => {
  console.error('[seed] Failed:', error instanceof Error ? error.message : String(error));
  process.exit(1);
});
