#!/usr/bin/env node
/**
 * Promote (or update) an existing passkey user's compiler role (`admin` | `user`)
 * in PostgreSQL using the existing `users` and `compiler_user_roles` tables.
 *
 * Usage:
 *   DATABASE_URL="postgresql://..." node scripts/promote-admin.mjs user@example.com
 *   node scripts/promote-admin.mjs --docker user@example.com
 *   node scripts/promote-admin.mjs --docker --role user user@example.com
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const VALID_ROLES = new Set(['admin', 'user']);
const DSN_PATTERN = /postgres(?:ql)?:\/\/[^\s"']+/gi;
const BEARER_PATTERN = /\b(Bearer\s+)[A-Za-z0-9._-]+/gi;

export function sanitizeSecretText(text) {
  return String(text ?? '')
    .replace(DSN_PATTERN, '[REDACTED_DSN]')
    .replace(BEARER_PATTERN, '$1[REDACTED]');
}

export function normalizeTargetEmail(rawEmail) {
  const trimmed = String(rawEmail ?? '').trim();
  if (trimmed.length === 0 || trimmed.length > 256 || /\s/.test(trimmed)) {
    throw new Error('Provide a valid non-empty user email/handle without whitespace.');
  }
  return trimmed;
}

export function parsePromoteArgs(argv) {
  let email = null;
  let role = 'admin';
  let useDocker = false;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--docker') {
      useDocker = true;
    } else if (arg === '--role') {
      const next = argv[i + 1];
      if (!next || !VALID_ROLES.has(next)) {
        throw new Error('--role must be "admin" or "user".');
      }
      role = next;
      i += 1;
    } else if (arg === '--email') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('--email requires a value.');
      }
      email = normalizeTargetEmail(next);
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!email) {
      email = normalizeTargetEmail(arg);
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
  }

  return { email, role, useDocker, help };
}

function loadPgPoolConstructor() {
  const req = createRequire(import.meta.url);
  const candidates = [
    path.join(REPO_ROOT, 'apps', 'compiler-workspace', 'node_modules', 'pg'),
    path.join(REPO_ROOT, 'apps', 'passkey-auth', 'node_modules', 'pg'),
    'pg',
  ];
  for (const candidate of candidates) {
    try {
      const mod = req(candidate);
      if (mod && typeof mod.Pool === 'function') {
        return mod.Pool;
      }
    } catch {
      // Try next candidate path.
    }
  }
  throw new Error(
    'Unable to locate the "pg" package. Run with --docker or install workspace dependencies first.',
  );
}

export async function promoteUserRole(executor, { email, role }) {
  const normalizedEmail = normalizeTargetEmail(email);
  if (!VALID_ROLES.has(role)) {
    throw new Error('Role must be "admin" or "user".');
  }

  const userRes = await executor.query(
    `SELECT id, handle, status
     FROM users
     WHERE LOWER(handle) = LOWER($1)
     LIMIT 1`,
    [normalizedEmail],
  );

  const userRow = userRes.rows?.[0];
  if (!userRow) {
    throw new Error('No registered user found matching the supplied email/handle.');
  }
  if (userRow.status !== 'active') {
    throw new Error(`User account cannot be promoted while status is "${userRow.status}".`);
  }

  await executor.query(
    `INSERT INTO compiler_user_roles (user_id, role, updated_at)
     VALUES ($1, $2, NOW())
     ON CONFLICT (user_id)
     DO UPDATE SET role = EXCLUDED.role, updated_at = NOW()`,
    [userRow.id, role],
  );

  await executor
    .query(
      `INSERT INTO compiler_audit_events (id, actor_user_id, event_type, outcome, resource_id, request_id, reason_code, created_at)
       VALUES ($1, NULL, 'ADMIN_ROLE_UPDATED', 'success', $2, $3, $4, NOW())`,
      [crypto.randomUUID(), userRow.id, crypto.randomUUID(), `ROLE_${role.toUpperCase()}`],
    )
    .catch(() => {});

  return {
    userId: userRow.id,
    role,
  };
}

async function runDirectDatabasePromotion(databaseUrl, opts) {
  const parsedUrl = new URL(databaseUrl);
  if (parsedUrl.protocol !== 'postgres:' && parsedUrl.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use postgres:// or postgresql:// scheme.');
  }
  const Pool = loadPgPoolConstructor();
  const pool = new Pool({
    connectionString: databaseUrl,
    max: 1,
    connectionTimeoutMillis: 3_000,
  });
  try {
    return await promoteUserRole(pool, opts);
  } finally {
    await pool.end().catch(() => {});
  }
}

function runDockerContainerPromotion({ email, role }) {
  const composeFile = path.join(REPO_ROOT, 'docker-compose.local.yml');
  const envFile = path.join(REPO_ROOT, '.env.local');
  if (!fs.existsSync(composeFile) || !fs.existsSync(envFile)) {
    throw new Error(
      'docker-compose.local.yml and .env.local are required for --docker mode, or set DATABASE_URL explicitly.',
    );
  }

  const inlineScript = `
import crypto from 'node:crypto';
import fs from 'node:fs';
import { Pool } from 'pg';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 1, connectionTimeoutMillis: 3000 });
try {
  const userRes = await pool.query(
    'SELECT id, status FROM users WHERE LOWER(handle) = LOWER($1) LIMIT 1',
    [input.email],
  );
  const user = userRes.rows[0];
  if (!user) {
    console.error('No registered user found matching the supplied email/handle.');
    process.exit(2);
  }
  if (user.status !== 'active') {
    console.error('User account cannot be promoted while status is "' + user.status + '".');
    process.exit(3);
  }
  await pool.query(
    'INSERT INTO compiler_user_roles (user_id, role, updated_at) VALUES ($1, $2, NOW()) ON CONFLICT (user_id) DO UPDATE SET role = EXCLUDED.role, updated_at = NOW()',
    [user.id, input.role],
  );
  await pool.query(
    "INSERT INTO compiler_audit_events (id, actor_user_id, event_type, outcome, resource_id, request_id, reason_code, created_at) VALUES ($1, NULL, 'ADMIN_ROLE_UPDATED', 'success', $2, $3, $4, NOW())",
    [crypto.randomUUID(), user.id, crypto.randomUUID(), 'ROLE_' + input.role.toUpperCase()],
  ).catch(() => {});
  console.log(JSON.stringify({ ok: true, userId: user.id, role: input.role }));
} finally {
  await pool.end().catch(() => {});
}
`.trim();

  const stdout = execFileSync(
    'docker',
    [
      'compose',
      '-f',
      composeFile,
      '--env-file',
      envFile,
      'exec',
      '-T',
      'compiler-workspace',
      'node',
      '--input-type=module',
      '-e',
      inlineScript,
    ],
    {
      cwd: REPO_ROOT,
      input: JSON.stringify({ email, role }),
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
    },
  );
  return JSON.parse(stdout.trim());
}

function printUsage() {
  console.log(
    [
      'Usage:',
      '  DATABASE_URL="postgresql://..." node scripts/promote-admin.mjs <email> [--role admin|user]',
      '  node scripts/promote-admin.mjs --docker <email> [--role admin|user]',
    ].join('\n'),
  );
}

async function main() {
  const parsed = parsePromoteArgs(process.argv.slice(2));
  if (parsed.help || !parsed.email) {
    printUsage();
    process.exit(parsed.help ? 0 : 1);
  }

  const result =
    !parsed.useDocker && process.env.DATABASE_URL
      ? await runDirectDatabasePromotion(process.env.DATABASE_URL, parsed)
      : runDockerContainerPromotion(parsed);

  console.log(
    JSON.stringify({
      ok: true,
      userId: result.userId,
      role: result.role,
    }),
  );
}

const isDirectEntry =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectEntry) {
  main().catch((err) => {
    const rawMsg =
      err && typeof err === 'object' && 'stderr' in err && err.stderr
        ? String(err.stderr)
        : err instanceof Error
          ? err.message
          : 'Role update failed.';
    console.error(`[promote-admin] ${sanitizeSecretText(rawMsg).trim()}`);
    process.exit(1);
  });
}
