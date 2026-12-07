import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { PGlite } from '@electric-sql/pglite';
import { eq } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/pglite';
import { migrate } from 'drizzle-orm/pglite/migrator';
import * as schema from '../db/schema.ts';

describe('Deployable Package & Non-Destructive Migration Invariants', () => {
  const tempMigDir = fs.mkdtempSync(path.join(os.tmpdir(), 'passkey-auth-migrator-'));

  after(() => {
    fs.rmSync(tempMigDir, { recursive: true, force: true });
  });

  it('ships .env.example with documentation comments only and zero embedded values or secrets', () => {
    const envExamplePath = path.resolve(process.cwd(), '.env.example');
    const content = fs.readFileSync(envExamplePath, 'utf8');
    const lines = content.split(/\r?\n/);

    const assignments = lines.filter(
      (line) => line.trim().length > 0 && !line.trim().startsWith('#'),
    );
    assert(
      assignments.length >= 10,
      'Expected documented environment variable keys in .env.example',
    );

    for (const assignment of assignments) {
      assert.match(
        assignment,
        /^[A-Z0-9_]+=$/,
        `.env.example line "${assignment}" must contain key= only with zero values or secrets`,
      );
    }

    assert(content.includes('AUTH_ORIGIN='));
    assert(content.includes('AUTH_RP_ID='));
    assert(content.includes('DATABASE_URL='));
    assert(content.includes('RECOVERY_PEPPER='));
    assert(content.includes('AUDIT_HASH_KEY='));
  });

  it('provides hardened multi-stage Dockerfile, .dockerignore, entrypoint, and production Docker Compose', () => {
    const root = process.cwd();
    const dockerfile = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8');
    const dockerignore = fs.readFileSync(path.join(root, '.dockerignore'), 'utf8');
    const entrypoint = fs.readFileSync(path.join(root, 'docker', 'entrypoint.sh'), 'utf8');
    const prodCompose = fs.readFileSync(path.join(root, 'docker-compose.prod.yml'), 'utf8');

    assert(dockerfile.includes('AS deps'));
    assert(dockerfile.includes('AS builder'));
    assert(dockerfile.includes('AS runner'));
    assert(dockerfile.includes('USER nextjs'));
    assert(dockerfile.includes('HEALTHCHECK'));
    assert(dockerfile.includes('src/db/migrate.mjs'));
    assert.equal(dockerfile.includes('.env'), false);

    assert(dockerignore.includes('.env.*'));
    assert(dockerignore.includes('!.env.example'));
    assert(dockerignore.includes('node_modules'));

    assert(entrypoint.includes('node src/db/migrate.mjs'));
    assert(entrypoint.includes('exec node server.js'));
    assert.equal(entrypoint.includes('push --force'), false);

    assert(prodCompose.includes('no-new-privileges:true'));
    assert(prodCompose.includes('cap_drop:'));
    assert(prodCompose.includes('read_only: true'));
    assert(prodCompose.includes('caddy:'));
    assert.equal(prodCompose.includes('passkey_auth_dev_only'), false);
  });

  it('documents HTTPS, exact AUTH_ORIGIN, valid AUTH_RP_ID, credential-break warning, secrets, biometrics, backup, rollback, release, and IR', () => {
    const guide = fs.readFileSync(
      path.resolve(process.cwd(), 'docs', 'deployment-guide.md'),
      'utf8',
    );
    assert.match(guide, /production passkeys require HTTPS/i);
    assert.match(guide, /AUTH_ORIGIN.*must exactly match/i);
    assert.match(guide, /AUTH_RP_ID.*valid domain scope/i);
    assert.match(
      guide,
      /Changing `AUTH_RP_ID` or `AUTH_ORIGIN` incorrectly breaks existing passkey credentials/i,
    );
    assert.match(guide, /secret manager/i);
    assert.match(guide, /No private key or biometric data is stored/i);
    assert.match(guide, /Backup Procedure/i);
    assert.match(guide, /Restore Procedure/i);
    assert.match(guide, /Rollback Guidance/i);
    assert.match(guide, /Release Checklist/i);
    assert.match(guide, /Suspicious Credential Enrollment/i);
    assert.match(guide, /Stolen or Exposed One-Time Recovery Codes/i);
    assert.match(guide, /Session Compromise/i);
  });

  it('applies Drizzle migrations idempotently without erasing existing PostgreSQL data', async () => {
    const migratorScript = fs.readFileSync(
      path.resolve(process.cwd(), 'src', 'db', 'migrate.mjs'),
      'utf8',
    );
    assert(migratorScript.includes('pg_advisory_lock'));
    assert(migratorScript.includes('drizzle-orm/node-postgres/migrator'));

    const client = new PGlite(tempMigDir);
    await client.waitReady;
    const db = drizzle(client, { schema });
    const migrationsFolder = path.resolve(process.cwd(), 'drizzle');

    // First startup migration
    await migrate(db, { migrationsFolder });

    const [inserted] = await db
      .insert(schema.users)
      .values({
        handle: 'persist.check@example.com',
        webauthnUserId: crypto.randomBytes(32).toString('base64url'),
        displayName: 'Persistence Check',
      })
      .returning({ id: schema.users.id });
    assert(inserted);

    // Re-running startup migrations must be non-destructive and keep existing rows intact
    await migrate(db, { migrationsFolder });
    const found = await db
      .select({ id: schema.users.id, handle: schema.users.handle })
      .from(schema.users)
      .where(eq(schema.users.id, inserted.id));

    assert.equal(found.length, 1);
    assert.equal(found[0]?.handle, 'persist.check@example.com');
    await client.close();
  });
});
