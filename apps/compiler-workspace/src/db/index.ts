import crypto from 'node:crypto';
import fs from 'node:fs';
import { Pool } from 'pg';
import { getCompilerEnv } from '../env.ts';

export interface SqlExecutor {
  query<R extends Record<string, unknown> = Record<string, unknown>>(
    text: string,
    params?: readonly unknown[],
  ): Promise<{ rows: R[] }>;
}

const COMPILER_WORKSPACE_DDL = [
  `CREATE TABLE IF NOT EXISTS compiler_user_roles (
    user_id UUID PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS compiler_policies (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    name TEXT NOT NULL,
    dsl_source TEXT NOT NULL,
    rules_summary_json TEXT NOT NULL,
    artifact_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_policies_owner_idx ON compiler_policies(owner_user_id, created_at DESC);`,
  `CREATE TABLE IF NOT EXISTS compiler_artifacts (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    storage_rel_path TEXT NOT NULL,
    cpp_size_bytes INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_artifacts_owner_idx ON compiler_artifacts(owner_user_id, created_at DESC);`,
  `CREATE TABLE IF NOT EXISTS compiler_audit_events (
    id UUID PRIMARY KEY,
    actor_user_id UUID,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'blocked')),
    resource_id TEXT,
    request_id TEXT NOT NULL,
    reason_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_audit_actor_idx ON compiler_audit_events(actor_user_id, created_at DESC);`,
  `CREATE TABLE IF NOT EXISTS compiler_rate_limit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_key TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    window_start TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    blocked_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_rate_limit_expires_idx ON compiler_rate_limit_events(expires_at);`,
  `CREATE TABLE IF NOT EXISTS compiler_runs (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    policy_id UUID,
    artifact_id UUID,
    policy_name TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    dsl_source TEXT,
    ok BOOLEAN NOT NULL,
    blocked_at TEXT,
    metrics_json TEXT NOT NULL DEFAULT '{}',
    stages_json TEXT NOT NULL DEFAULT '{}',
    telemetry_json TEXT NOT NULL DEFAULT '[]',
    durations_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `ALTER TABLE compiler_runs ADD COLUMN IF NOT EXISTS dsl_source TEXT;`,
  `ALTER TABLE compiler_runs ADD COLUMN IF NOT EXISTS metrics_json TEXT NOT NULL DEFAULT '{}';`,
  `ALTER TABLE compiler_runs ALTER COLUMN stages_json SET DEFAULT '{}';`,
  `ALTER TABLE compiler_runs ALTER COLUMN telemetry_json SET DEFAULT '[]';`,
  `CREATE INDEX IF NOT EXISTS compiler_runs_owner_idx ON compiler_runs(owner_user_id, created_at DESC);`,
  `CREATE TABLE IF NOT EXISTS compiler_run_stages (
    run_id UUID NOT NULL REFERENCES compiler_runs(id) ON DELETE CASCADE,
    stage_name TEXT NOT NULL,
    payload JSONB NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (run_id, stage_name)
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_run_stages_run_idx ON compiler_run_stages(run_id);`,
  `CREATE TABLE IF NOT EXISTS compiler_benchmark_jobs (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    total_count INTEGER NOT NULL,
    completed_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    error_code TEXT,
    summary_json JSONB
  );`,
  `CREATE INDEX IF NOT EXISTS compiler_benchmark_jobs_owner_idx ON compiler_benchmark_jobs(owner_user_id, created_at DESC, id DESC);`,
  `CREATE UNIQUE INDEX IF NOT EXISTS compiler_benchmark_one_active_per_user_idx ON compiler_benchmark_jobs(owner_user_id) WHERE status IN ('queued', 'running');`,
  `CREATE TABLE IF NOT EXISTS compiler_benchmark_results (
    job_id UUID NOT NULL REFERENCES compiler_benchmark_jobs(id) ON DELETE CASCADE,
    scenario_id TEXT NOT NULL,
    category TEXT NOT NULL,
    route TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'skipped', 'error')),
    expected_verdict TEXT NOT NULL,
    actual_verdict TEXT,
    expected_risk TEXT NOT NULL,
    actual_risk TEXT,
    blocked_at TEXT,
    risk_match BOOLEAN,
    reason TEXT NOT NULL,
    duration_ms DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (job_id, scenario_id)
  );`,
  `ALTER TABLE compiler_benchmark_results ADD COLUMN IF NOT EXISTS blocked_at TEXT;`,
  `ALTER TABLE compiler_benchmark_results ADD COLUMN IF NOT EXISTS risk_match BOOLEAN;`,
  `CREATE INDEX IF NOT EXISTS compiler_benchmark_results_job_status_idx ON compiler_benchmark_results(job_id, status);`,
];

const PIPELINE_STAGE_KEYS = [
  'guard',
  'tokens',
  'ast',
  'constraints',
  'ir',
  'validator',
  'audit',
  'test',
] as const;

/**
 * Idempotently migrates legacy `compiler_runs` rows that still hold full stage bodies
 * inside `stages_json` / `telemetry_json` into `compiler_run_stages`, without data loss.
 */
export async function migrateLegacyCompilerRuns(executor: SqlExecutor): Promise<number> {
  const legacyRes = await executor.query<{
    id: string;
    policy_id: string | null;
    dsl_source: string | null;
    stages_json: string;
    telemetry_json: string;
    created_at: string | Date;
  }>(
    `SELECT id, policy_id, dsl_source, stages_json, telemetry_json, created_at
     FROM compiler_runs
     WHERE (stages_json IS NOT NULL AND stages_json <> '' AND stages_json <> '{}')
        OR (telemetry_json IS NOT NULL AND telemetry_json <> '' AND telemetry_json <> '[]')`,
  );

  let migratedCount = 0;
  for (const row of legacyRes.rows) {
    let parsedStages: Record<string, unknown> = {};
    try {
      const raw = JSON.parse(row.stages_json || '{}') as unknown;
      if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
        parsedStages = raw as Record<string, unknown>;
      }
    } catch {
      parsedStages = {};
    }

    let parsedTelemetry: unknown[] = [];
    try {
      const rawTel = JSON.parse(row.telemetry_json || '[]') as unknown;
      if (Array.isArray(rawTel)) {
        parsedTelemetry = rawTel;
      }
    } catch {
      parsedTelemetry = [];
    }

    const stageEntries: Array<{ name: string; payload: unknown }> = [];
    let automataMetrics: unknown = null;
    let automataBytes = 0;

    for (const key of PIPELINE_STAGE_KEYS) {
      const val = parsedStages[key];
      if (val === null || val === undefined) {
        continue;
      }
      if (key === 'ir' && typeof val === 'object' && !Array.isArray(val)) {
        const irObj = { ...(val as Record<string, unknown>) };
        const rawAutomata = irObj.automata;
        if (
          rawAutomata &&
          typeof rawAutomata === 'object' &&
          !Array.isArray(rawAutomata) &&
          !('fetchUrl' in (rawAutomata as Record<string, unknown>))
        ) {
          const automataPayloadStr = JSON.stringify(rawAutomata);
          automataBytes = Buffer.byteLength(automataPayloadStr, 'utf8');
          automataMetrics = (rawAutomata as { metrics?: unknown }).metrics ?? null;
          stageEntries.push({ name: 'automata', payload: rawAutomata });
          irObj.automata = {
            available: true,
            sizeBytes: automataBytes,
            fetchUrl: `/compiler/api/pipeline/runs/${row.id}/stages/automata`,
            ...(automataMetrics ? { metrics: automataMetrics } : {}),
          };
        }
        stageEntries.push({ name: 'ir', payload: irObj });
      } else {
        stageEntries.push({ name: key, payload: val });
      }
    }

    if (parsedTelemetry.length > 0) {
      stageEntries.push({ name: 'telemetry', payload: parsedTelemetry });
    }

    const createdAt = new Date(row.created_at);
    for (const entry of stageEntries) {
      const serialized = JSON.stringify(entry.payload);
      const sizeBytes = Buffer.byteLength(serialized, 'utf8');
      await executor.query(
        `INSERT INTO compiler_run_stages (run_id, stage_name, payload, size_bytes, created_at)
         VALUES ($1, $2, $3::jsonb, $4, $5)
         ON CONFLICT (run_id, stage_name) DO NOTHING`,
        [row.id, entry.name, serialized, sizeBytes, createdAt],
      );
    }

    let dslSource = row.dsl_source;
    if (!dslSource && row.policy_id) {
      const polRes = await executor.query<{ dsl_source: string }>(
        `SELECT dsl_source FROM compiler_policies WHERE id = $1 LIMIT 1`,
        [row.policy_id],
      );
      dslSource = polRes.rows[0]?.dsl_source ?? null;
    }

    const tokensObj = parsedStages.tokens as { count?: number } | undefined;
    const astObj = parsedStages.ast as { nodeCount?: number; hitlRequired?: boolean } | undefined;
    const valObj = parsedStages.validator as { cppSizeBytes?: number } | undefined;
    const auditObj = parsedStages.audit as { gate2_passed?: boolean } | undefined;
    const testObj = parsedStages.test as {
      tests_passed?: number;
      tests_total?: number;
      conformance_rate?: number;
    } | undefined;
    const metricsObj = {
      ...(typeof tokensObj?.count === 'number' ? { tokenCount: tokensObj.count } : {}),
      ...(typeof astObj?.nodeCount === 'number' ? { astNodeCount: astObj.nodeCount } : {}),
      ...(typeof astObj?.hitlRequired === 'boolean' ? { hitlRequired: astObj.hitlRequired } : {}),
      ...(automataMetrics && typeof automataMetrics === 'object' ? { automataMetrics } : {}),
      ...(typeof valObj?.cppSizeBytes === 'number' ? { cppSizeBytes: valObj.cppSizeBytes } : {}),
      ...(typeof auditObj?.gate2_passed === 'boolean' ? { gate2Passed: auditObj.gate2_passed } : {}),
      ...(typeof testObj?.tests_total === 'number'
        ? {
            testsTotal: testObj.tests_total,
            testsPassed: testObj.tests_passed ?? 0,
            conformanceRate: testObj.conformance_rate ?? 0,
          }
        : {}),
      telemetryCount: parsedTelemetry.length,
    };

    await executor.query(
      `UPDATE compiler_runs
       SET stages_json = '{}',
           telemetry_json = '[]',
           metrics_json = CASE WHEN metrics_json = '{}' THEN $1 ELSE metrics_json END,
           dsl_source = COALESCE(dsl_source, $2)
       WHERE id = $3`,
      [JSON.stringify(metricsObj), dslSource, row.id],
    );

    migratedCount += 1;
  }
  return migratedCount;
}

/**
 * Idempotently marks any stale queued/running benchmark jobs left from an unexpected
 * process shutdown as failed (`INTERRUPTED`).
 */
export async function recoverInterruptedBenchmarkJobs(executor: SqlExecutor): Promise<number> {
  const res = await executor.query<{ id: string }>(
    `UPDATE compiler_benchmark_jobs
        SET status = 'failed',
            error_code = 'INTERRUPTED',
            finished_at = COALESCE(finished_at, NOW())
      WHERE status IN ('queued', 'running')
      RETURNING id`,
  );
  return res.rows.length;
}

const globalDb = globalThis as unknown as {
  __compilerExecutorPromise?: Promise<SqlExecutor>;
};

async function initTestPgliteExecutor(dataDir: string): Promise<SqlExecutor> {
  const { PGlite } = await import('@electric-sql/pglite');
  fs.mkdirSync(dataDir, { recursive: true });
  const client = new PGlite(dataDir);
  await client.waitReady;

  // In test mode, ensure shared auth tables + compiler tables exist if starting on an isolated DB.
  await client.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY,
      handle TEXT NOT NULL UNIQUE,
      webauthn_user_id TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active'
    );
    CREATE TABLE IF NOT EXISTS opaque_sessions (
      id UUID PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      auth_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      absolute_expires_at TIMESTAMPTZ NOT NULL,
      revoked_at TIMESTAMPTZ
    );
  `);

  for (const ddl of COMPILER_WORKSPACE_DDL) {
    await client.exec(ddl);
  }

  const executor: SqlExecutor = {
    async query<R extends Record<string, unknown>>(text: string, params?: readonly unknown[]) {
      const res = await client.query<R>(text, params ? [...params] : undefined);
      return { rows: res.rows };
    },
  };
  await migrateLegacyCompilerRuns(executor);
  await recoverInterruptedBenchmarkJobs(executor);
  return executor;
}

async function initPostgresExecutor(): Promise<SqlExecutor> {
  const env = getCompilerEnv();
  const pool = new Pool({
    connectionString: env.DATABASE_URL,
    max: 8,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 2_000,
  });
  for (const ddl of COMPILER_WORKSPACE_DDL) {
    await pool.query(ddl);
  }
  const executor: SqlExecutor = {
    async query<R extends Record<string, unknown>>(text: string, params?: readonly unknown[]) {
      const res = await pool.query<R>(text, params ? [...params] : undefined);
      return { rows: res.rows };
    },
  };
  await migrateLegacyCompilerRuns(executor);
  await recoverInterruptedBenchmarkJobs(executor);
  return executor;
}

export async function getCompilerDb(): Promise<SqlExecutor> {
  if (!globalDb.__compilerExecutorPromise) {
    const env = getCompilerEnv();
    const pgliteDir = process.env.COMPILER_TEST_PGLITE_DIR;
    if (env.NODE_ENV === 'test' && pgliteDir) {
      globalDb.__compilerExecutorPromise = initTestPgliteExecutor(pgliteDir);
    } else {
      globalDb.__compilerExecutorPromise = initPostgresExecutor();
    }
  }
  return globalDb.__compilerExecutorPromise;
}

export async function checkCompilerDbHealth(): Promise<'connected' | 'unavailable'> {
  try {
    const db = await getCompilerDb();
    await db.query('SELECT 1 AS ok');
    return 'connected';
  } catch {
    return 'unavailable';
  }
}

export function newUuid(): string {
  return crypto.randomUUID();
}
