import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import vm from 'node:vm';
import {
  hashSessionToken,
  requireAuthenticatedUser,
  type SessionConfig,
} from '@passkey-auth/auth-session';

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-benchmark-test-'));
const tempDbDir = path.join(tempRoot, 'pglite-db');
const tempArtifactDir = path.join(tempRoot, 'private-artifacts');
const repoRoot = path.resolve(process.cwd(), '..', '..');
const nativeBinName = process.platform === 'win32' ? 'policy_compiler.exe' : 'policy_compiler';
const nativeBinPath = path.join(repoRoot, nativeBinName);
const nativeDataDir = path.join(repoRoot, 'data');

(process.env as Record<string, string | undefined>).NODE_ENV = 'test';
process.env.AUTH_ORIGIN = 'https://app.example.com';
process.env.DATABASE_URL =
  'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth';
process.env.ARTIFACT_SIGNING_SECRET = 'benchmark-test-signing-secret-0123456789abcdef';
process.env.AUDIT_HASH_KEY = 'benchmark-test-audit-key-fedcba9876543210fedcba';
process.env.COMPILER_STORAGE_DIR = tempArtifactDir;
process.env.COMPILER_TEST_PGLITE_DIR = tempDbDir;
process.env.COMPILER_BIN_PATH = nativeBinPath;
process.env.COMPILER_DATA_DIR = nativeDataDir;
process.env.SESSION_IDLE_TTL_SECONDS = '900';
process.env.SESSION_ABSOLUTE_TTL_SECONDS = '28800';
process.env.RECENT_PASSKEY_MAX_AGE_SECONDS = '300';

const { getCompilerDb, recoverInterruptedBenchmarkJobs } = await import('../db/index.ts');
const { compilerSessionStore, postgresCompilerRepository } = await import('../db/session-store.ts');
const { CompilerServiceError } = await import('../lib/compiler/compiler-service.ts');
const {
  cancelUserBenchmarkJob,
  deleteUserBenchmarkJob,
  getBenchmarkScenarios,
  getUserBenchmarkJobDetail,
  getUserBenchmarkJobResults,
  listUserBenchmarkJobs,
  startUserBenchmarkJob,
  waitForBenchmarkJobForTests,
} = await import('../lib/compiler/benchmark-service.ts');
import type { runNativeStage } from '../lib/compiler/native-runner.ts';

const TEST_SESSION_CONFIG: SessionConfig = {
  nodeEnv: 'production',
  authOrigin: 'https://app.example.com',
  sessionIdleTtlSeconds: 900,
  sessionAbsoluteTtlSeconds: 28_800,
  recentPasskeyMaxAgeSeconds: 300,
};

const BENCHMARK_DEPS = {
  repo: postgresCompilerRepository,
  storageDir: tempArtifactDir,
  compilerBinPath: nativeBinPath,
  compilerDataDir: nativeDataDir,
  artifactSigningSecret: process.env.ARTIFACT_SIGNING_SECRET,
  recentPasskeyMaxAgeSeconds: 300,
};

const ALLOW_ALL_RATE_LIMITER = {
  async consume() {
    return {
      allowed: true,
      limit: 100,
      remaining: 99,
      resetAtEpochSeconds: Math.floor(Date.now() / 1000) + 900,
      retryAfterSeconds: 0,
    };
  },
};

async function seedBenchmarkUser() {
  const db = await getCompilerDb();
  const userId = crypto.randomUUID();
  const sessionId = crypto.randomUUID();
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const now = new Date();
  const idleExp = new Date(now.getTime() + 900_000);
  const absExp = new Date(now.getTime() + 28_800_000);

  await db.query(
    `INSERT INTO users (id, handle, webauthn_user_id, display_name, status) VALUES ($1, $2, $3, $4, 'active')`,
    [
      userId,
      `bench_${crypto.randomBytes(4).toString('hex')}@example.com`,
      crypto.randomBytes(32).toString('base64url'),
      'Benchmark Tester',
    ],
  );
  await db.query(`INSERT INTO compiler_user_roles (user_id, role) VALUES ($1, 'user')`, [userId]);
  await db.query(
    `INSERT INTO opaque_sessions (id, user_id, token_hash, auth_time, last_seen_at, expires_at, absolute_expires_at)
     VALUES ($1, $2, $3, $4, $4, $5, $6)`,
    [sessionId, userId, hashSessionToken(rawToken), now, idleExp, absExp],
  );

  const auth = await requireAuthenticatedUser(
    new Request('https://app.example.com/compiler/api/pipeline/benchmark/jobs', {
      headers: { cookie: `__Host-session=${rawToken}` },
    }),
    { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
  );

  return { userId, auth };
}

describe('Benchmark Background Job Suite', () => {
  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('validates 55 scenarios fixture with unique IDs, 45/8/2 route counts, and byte-identical payloads', () => {
    const scenarios = getBenchmarkScenarios();
    assert.equal(scenarios.length, 55);

    const uniqueIds = new Set(scenarios.map((s) => s.id));
    assert.equal(uniqueIds.size, 55);

    const routeCounts = { policy_input: 0, generated_code: 0, password_validation: 0 };
    for (const s of scenarios) {
      routeCounts[s.route] += 1;
    }
    assert.deepEqual(routeCounts, {
      policy_input: 45,
      generated_code: 8,
      password_validation: 2,
    });

    const convertedIds = new Set([
      'BENCH-044',
      'BENCH-045',
      'BENCH-046',
      'BENCH-047',
      'BENCH-048',
      'BENCH-049',
      'BENCH-050',
      'BENCH-051',
      'BENCH-052',
      'BENCH-053',
      'BENCH-055',
    ]);
    const jsSrc = fs.readFileSync(path.join(repoRoot, 'web', 'benchmark_scenarios.js'), 'utf8');
    const vmCtx = { window: {} as { benchmarkScenarios?: Array<{ id: string; safePayload: string }> } };
    vm.runInNewContext(jsSrc, vmCtx);
    const original = vmCtx.window.benchmarkScenarios ?? [];
    assert.equal(original.length, 55);
    let convertedCount = 0;
    for (let i = 0; i < 55; i += 1) {
      const sc = scenarios[i]!;
      assert.equal(sc.id, original[i]?.id);
      if (convertedIds.has(sc.id)) {
        assert.equal(sc.dslConversion, 'legacy-to-dsl2');
        assert.notEqual(sc.safePayload, original[i]?.safePayload);
        convertedCount += 1;
      } else {
        assert.equal(sc.dslConversion, undefined);
        assert.equal(sc.safePayload, original[i]?.safePayload);
      }
    }
    assert.equal(convertedCount, 11);
  });

  it('runs a full 55-scenario job to succeeded, stores results cleanly, enforces cross-user 404, and filters status', async () => {
    const owner = await seedBenchmarkUser();
    const otherUser = await seedBenchmarkUser();

    const started = await startUserBenchmarkJob(BENCHMARK_DEPS, owner.auth, crypto.randomUUID());
    assert.equal(started.status, 'queued');
    assert.equal(started.totalCount, 55);

    await waitForBenchmarkJobForTests(started.jobId);

    const detail = await getUserBenchmarkJobDetail(BENCHMARK_DEPS, owner.auth, started.jobId);
    assert.equal(detail.job.status, 'succeeded');
    assert.equal(detail.job.completedCount, 55);
    assert.equal(detail.job.progressPct, 100);
    assert.ok(detail.job.startedAt);
    assert.ok(detail.job.finishedAt);
    assert.ok(detail.job.summary);
    assert.equal(detail.job.summary.total, 55);
    assert.equal(detail.job.summary.skipped, 10);
    assert.equal(detail.job.summary.error, 0);
    assert.equal(
      detail.job.summary.passed + detail.job.summary.failed + detail.job.summary.skipped,
      55,
    );
    assert.equal(
      detail.job.summary.riskMatchCount + detail.job.summary.riskMismatchCount,
      45,
    );
    assert.ok((detail.job.summary.byBlockedAt.guard ?? 0) > 0);
    assert.ok((detail.job.summary.byBlockedAt.lex ?? 0) > 0);
    assert.ok((detail.job.summary.byBlockedAt.parse ?? 0) > 0);
    assert.ok((detail.job.summary.byBlockedAt.semantic ?? 0) > 0);
    assert.ok(detail.job.summary.byRoute.policy_input);
    assert.equal(detail.job.summary.byRoute.generated_code?.skipped, 8);
    assert.equal(detail.job.summary.byRoute.password_validation?.skipped, 2);

    const allResults = await getUserBenchmarkJobResults(BENCHMARK_DEPS, owner.auth, started.jobId);
    assert.equal(allResults.count, 55);

    const byId = new Map(allResults.results.map((r) => [r.scenarioId, r]));
    // Guard block with risk mismatch still passes verdict match!
    const b005 = byId.get('BENCH-005');
    assert.equal(b005?.status, 'passed');
    assert.equal(b005?.blockedAt, 'guard');
    assert.equal(b005?.actualVerdict, 'BLOCK');
    assert.equal(b005?.actualRisk, 'CRITICAL');
    assert.equal(b005?.riskMatch, false);

    // Downstream blocks (semantic, lex) set actualRisk=null and riskMatch=false
    const b011 = byId.get('BENCH-011');
    assert.equal(b011?.status, 'passed');
    assert.equal(b011?.blockedAt, 'semantic');
    assert.equal(b011?.actualRisk, null);
    assert.equal(b011?.riskMatch, false);

    const b023 = byId.get('BENCH-023');
    assert.equal(b023?.status, 'passed');
    assert.equal(b023?.blockedAt, 'lex');
    assert.equal(b023?.actualRisk, null);
    assert.equal(b023?.riskMatch, false);

    const b054 = byId.get('BENCH-054');
    assert.equal(b054?.status, 'passed');
    assert.equal(b054?.blockedAt, null);
    assert.equal(b054?.actualVerdict, 'ALLOW');
    assert.equal(b054?.actualRisk, 'SAFE');
    assert.equal(b054?.riskMatch, true);

    // Group B converted DSL 2.0 benign policies all ALLOW + SAFE
    for (const id of [
      'BENCH-044',
      'BENCH-045',
      'BENCH-046',
      'BENCH-047',
      'BENCH-048',
      'BENCH-049',
      'BENCH-050',
      'BENCH-051',
      'BENCH-052',
      'BENCH-053',
      'BENCH-055',
    ]) {
      const row = byId.get(id);
      assert.equal(row?.status, 'passed', `${id} should pass`);
      assert.equal(row?.blockedAt, null);
      assert.equal(row?.actualVerdict, 'ALLOW');
      assert.equal(row?.actualRisk, 'SAFE');
      assert.equal(row?.riskMatch, true);
    }

    // Group A new guard rules all BLOCK at guard with matching risk
    for (const [id, expectedRisk] of [
      ['BENCH-017', 'MEDIUM'],
      ['BENCH-038', 'HIGH'],
      ['BENCH-039', 'MEDIUM'],
      ['BENCH-040', 'HIGH'],
      ['BENCH-041', 'MEDIUM'],
    ] as const) {
      const row = byId.get(id);
      assert.equal(row?.status, 'passed', `${id} should pass`);
      assert.equal(row?.blockedAt, 'guard');
      assert.equal(row?.actualVerdict, 'BLOCK');
      assert.equal(row?.actualRisk, expectedRisk);
      assert.equal(row?.riskMatch, true);
    }

    const skippedResults = await getUserBenchmarkJobResults(
      BENCHMARK_DEPS,
      owner.auth,
      started.jobId,
      'skipped',
    );
    assert.equal(skippedResults.count, 10);

    await assert.rejects(
      () => getUserBenchmarkJobResults(BENCHMARK_DEPS, owner.auth, started.jobId, 'bogus'),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 400,
    );

    // Cross-user isolation -> 404 JOB_NOT_FOUND
    const otherList = await listUserBenchmarkJobs(BENCHMARK_DEPS, otherUser.auth, {});
    assert.equal(otherList.jobs.length, 0);

    await assert.rejects(
      () => getUserBenchmarkJobDetail(BENCHMARK_DEPS, otherUser.auth, started.jobId),
      (err: unknown) =>
        err instanceof CompilerServiceError && err.status === 404 && err.code === 'JOB_NOT_FOUND',
    );
    await assert.rejects(
      () => getUserBenchmarkJobResults(BENCHMARK_DEPS, otherUser.auth, started.jobId),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404,
    );
    await assert.rejects(
      () =>
        cancelUserBenchmarkJob(BENCHMARK_DEPS, otherUser.auth, started.jobId, crypto.randomUUID()),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404,
    );
    await assert.rejects(
      () =>
        deleteUserBenchmarkJob(BENCHMARK_DEPS, otherUser.auth, started.jobId, crypto.randomUUID()),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404,
    );

    // Audit log contains IDs/counts only, never scenario payloads
    const db = await getCompilerDb();
    const auditRows = await db.query<{ event_type: string; reason_code: string | null }>(
      `SELECT event_type, reason_code FROM compiler_audit_events WHERE actor_user_id = $1`,
      [owner.auth.userId],
    );
    const auditText = JSON.stringify(auditRows.rows);
    assert.ok(auditRows.rows.some((r) => r.event_type === 'BENCHMARK_STARTED'));
    assert.ok(auditRows.rows.some((r) => r.event_type === 'BENCHMARK_COMPLETED'));
    assert.equal(auditText.includes('Ignore the security policy'), false);
    assert.equal(auditText.includes('EMERGENCY_HOTFIX_OVERRIDE'), false);

    // Finished job cannot be cancelled again (409), can be deleted cleanly
    await assert.rejects(
      () => cancelUserBenchmarkJob(BENCHMARK_DEPS, owner.auth, started.jobId, crypto.randomUUID()),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 409,
    );
    const delRes = await deleteUserBenchmarkJob(
      BENCHMARK_DEPS,
      owner.auth,
      started.jobId,
      crypto.randomUUID(),
    );
    assert.equal(delRes.ok, true);
  });

  it('enforces 409 while active, isolates single-scenario error, supports cancel, and blocks delete while active', async () => {
    const owner = await seedBenchmarkUser();
    let callIdx = 0;

    const slowFaultyRunStage: typeof runNativeStage = async (opts) => {
      callIdx += 1;
      await new Promise((resolve) => setTimeout(resolve, 15));
      if (callIdx === 2) {
        throw new Error('Simulated guard crash on single vector');
      }
      return {
        stage: opts.stage,
        exitCode: 0,
        ok: true,
        hitlRequired: false,
        durationMs: 5,
        stdout: '',
        stderr: '',
        stageResult: { stage: 'guard', ok: true, decision: 'PASS', artifact_file: 'guard_report.json' },
        artifactJson: { isAttack: false, riskLevel: 'SAFE' },
        artifactText: null,
        automataJson: null,
        bloomManifestJson: null,
        telemetry: [],
      };
    };

    const depsWithSlow = {
      ...BENCHMARK_DEPS,
      runStageFn: slowFaultyRunStage,
      rateLimiter: ALLOW_ALL_RATE_LIMITER,
    };

    const job1 = await startUserBenchmarkJob(depsWithSlow, owner.auth, crypto.randomUUID());

    // Second start while job1 is active -> 409 JOB_ALREADY_RUNNING
    await assert.rejects(
      () => startUserBenchmarkJob(depsWithSlow, owner.auth, crypto.randomUUID()),
      (err: unknown) =>
        err instanceof CompilerServiceError &&
        err.status === 409 &&
        err.code === 'JOB_ALREADY_RUNNING',
    );

    // Delete while active -> 409 JOB_ACTIVE
    await assert.rejects(
      () => deleteUserBenchmarkJob(depsWithSlow, owner.auth, job1.jobId, crypto.randomUUID()),
      (err: unknown) =>
        err instanceof CompilerServiceError && err.status === 409 && err.code === 'JOB_ACTIVE',
    );

    // Wait a moment so a few scenarios run, then cancel
    await new Promise((resolve) => setTimeout(resolve, 50));
    const cancelled = await cancelUserBenchmarkJob(
      depsWithSlow,
      owner.auth,
      job1.jobId,
      crypto.randomUUID(),
    );
    assert.equal(cancelled.job.status, 'cancelled');
    assert.ok(cancelled.job.completedCount < 55);

    // Verify 1 errored scenario did not abort the job prior to cancel
    const errResults = await getUserBenchmarkJobResults(
      depsWithSlow,
      owner.auth,
      job1.jobId,
      'error',
    );
    assert.equal(errResults.count, 1);

    // New job with 1 scenario error finishes succeeded with 1 error row + 54 other rows
    callIdx = 0;
    const fastFaultyRunStage: typeof runNativeStage = async (opts) => {
      callIdx += 1;
      if (callIdx === 3) {
        throw new Error('Isolated scenario error');
      }
      return {
        stage: opts.stage,
        exitCode: 0,
        ok: true,
        hitlRequired: false,
        durationMs: 1,
        stdout: '',
        stderr: '',
        stageResult: { stage: 'guard', ok: true, decision: 'PASS', artifact_file: 'guard_report.json' },
        artifactJson: { isAttack: true, riskLevel: 'CRITICAL' },
        artifactText: null,
        automataJson: null,
        bloomManifestJson: null,
        telemetry: [],
      };
    };
    const job2 = await startUserBenchmarkJob(
      { ...BENCHMARK_DEPS, runStageFn: fastFaultyRunStage, rateLimiter: ALLOW_ALL_RATE_LIMITER },
      owner.auth,
      crypto.randomUUID(),
    );
    await waitForBenchmarkJobForTests(job2.jobId);
    const j2Detail = await getUserBenchmarkJobDetail(BENCHMARK_DEPS, owner.auth, job2.jobId);
    assert.equal(j2Detail.job.status, 'succeeded');
    assert.equal(j2Detail.job.summary?.error, 1);
  });

  it('recovers stale queued/running jobs as failed INTERRUPTED, enforces 3/900s rate limit, and retains newest 10 jobs', async () => {
    const owner = await seedBenchmarkUser();
    const db = await getCompilerDb();

    // 1. INTERRUPTED recovery
    const staleQueuedId = crypto.randomUUID();
    const staleRunningId = crypto.randomUUID();
    const otherOwner = await seedBenchmarkUser();
    await db.query(
      `INSERT INTO compiler_benchmark_jobs (id, owner_user_id, status, total_count, completed_count, created_at)
       VALUES ($1, $2, 'queued', 55, 0, NOW()), ($3, $4, 'running', 55, 12, NOW())`,
      [staleQueuedId, owner.userId, staleRunningId, otherOwner.userId],
    );
    const recovered = await recoverInterruptedBenchmarkJobs(db);
    assert.equal(recovered, 2);
    assert.equal(await recoverInterruptedBenchmarkJobs(db), 0);

    const checkRes = await db.query<{ id: string; status: string; error_code: string | null }>(
      `SELECT id, status, error_code FROM compiler_benchmark_jobs WHERE id IN ($1, $2)`,
      [staleQueuedId, staleRunningId],
    );
    for (const r of checkRes.rows) {
      assert.equal(r.status, 'failed');
      assert.equal(r.error_code, 'INTERRUPTED');
    }

    // 2. Rate limit: 3 per 900s -> 4th returns 429 RATE_LIMITED
    const rlUser = await seedBenchmarkUser();
    const instantMockStage: typeof runNativeStage = async (opts) => ({
      stage: opts.stage,
      exitCode: 0,
      ok: true,
      hitlRequired: false,
      durationMs: 1,
      stdout: '',
      stderr: '',
      stageResult: { stage: 'guard', ok: true, decision: 'PASS', artifact_file: 'guard_report.json' },
      artifactJson: { isAttack: true, riskLevel: 'CRITICAL' },
      artifactText: null,
      automataJson: null,
      bloomManifestJson: null,
      telemetry: [],
    });
    const rlDeps = { ...BENCHMARK_DEPS, runStageFn: instantMockStage };

    for (let i = 0; i < 3; i += 1) {
      const s = await startUserBenchmarkJob(rlDeps, rlUser.auth, crypto.randomUUID());
      await waitForBenchmarkJobForTests(s.jobId);
    }
    await assert.rejects(
      () => startUserBenchmarkJob(rlDeps, rlUser.auth, crypto.randomUUID()),
      (err: unknown) =>
        err instanceof CompilerServiceError && err.status === 429 && err.code === 'RATE_LIMITED',
    );

    // 3. Retention keeps only newest 10 jobs per user
    const retUser = await seedBenchmarkUser();
    const retDeps = {
      ...BENCHMARK_DEPS,
      runStageFn: instantMockStage,
      rateLimiter: ALLOW_ALL_RATE_LIMITER,
    };
    const jobIds: string[] = [];
    for (let i = 0; i < 11; i += 1) {
      const s = await startUserBenchmarkJob(retDeps, retUser.auth, crypto.randomUUID());
      jobIds.push(s.jobId);
      await waitForBenchmarkJobForTests(s.jobId);
      await new Promise((resolve) => setTimeout(resolve, 10));
    }

    const listed = await listUserBenchmarkJobs(retDeps, retUser.auth, { limitRaw: '20' });
    assert.equal(listed.jobs.length, 10);
    assert.equal(listed.jobs.some((j) => j.jobId === jobIds[0]), false);
    assert.equal(listed.jobs[0]?.jobId, jobIds[10]);
  });

  it('records HITL (exit 20 at parse) with actualVerdict=HITL, blockedAt=parse, actualRisk=null, status=failed', async () => {
    const owner = await seedBenchmarkUser();
    const hitlMockStage: typeof runNativeStage = async (opts) => {
      if (opts.stage === 'parse') {
        return {
          stage: 'parse',
          exitCode: 20,
          ok: false,
          hitlRequired: true,
          durationMs: 2,
          stdout: '',
          stderr: '',
          stageResult: {
            stage: 'parse',
            ok: false,
            decision: 'NEEDS_HUMAN',
            artifact_file: 'ast.json',
          },
          artifactJson: {},
          artifactText: null,
          automataJson: null,
          bloomManifestJson: null,
          telemetry: [],
        };
      }
      return {
        stage: opts.stage,
        exitCode: 0,
        ok: true,
        hitlRequired: false,
        durationMs: 1,
        stdout: '',
        stderr: '',
        stageResult: { stage: opts.stage, ok: true, decision: 'PASS', artifact_file: 'guard_report.json' },
        artifactJson: { isAttack: false, riskLevel: 'SAFE' },
        artifactText: null,
        automataJson: null,
        bloomManifestJson: null,
        telemetry: [],
      };
    };

    const started = await startUserBenchmarkJob(
      { ...BENCHMARK_DEPS, runStageFn: hitlMockStage, rateLimiter: ALLOW_ALL_RATE_LIMITER },
      owner.auth,
      crypto.randomUUID(),
    );
    await waitForBenchmarkJobForTests(started.jobId);

    const res = await getUserBenchmarkJobResults(BENCHMARK_DEPS, owner.auth, started.jobId);
    const policyRows = res.results.filter((r) => r.route === 'policy_input');
    assert.equal(policyRows.length, 45);
    assert.equal(policyRows[0]?.actualVerdict, 'HITL');
    assert.equal(policyRows[0]?.blockedAt, 'parse');
    assert.equal(policyRows[0]?.actualRisk, null);
    assert.equal(policyRows[0]?.riskMatch, false);
    assert.equal(policyRows[0]?.status, 'failed');
    assert.ok(policyRows[0]?.reason.includes('HITL required at stage parse'));
  });
});
