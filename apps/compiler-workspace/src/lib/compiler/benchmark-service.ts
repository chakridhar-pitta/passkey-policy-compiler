import crypto from 'node:crypto';
import fs from 'node:fs';
import { type AuthorizationContext, requireRole } from '@passkey-auth/auth-session';
import benchmarkScenariosRaw from './benchmark-scenarios.json' with { type: 'json' };
import {
  type BenchmarkJobStatus,
  type BenchmarkResultStatus,
  type SavedBenchmarkJobRecord,
  type SavedBenchmarkResultRecord,
} from '../../db/session-store.ts';
import { logCompilerSecurityEvent } from '../security/logger.ts';
import { BENCHMARK_JOB_RATE_LIMIT, postgresCompilerRateLimiter } from '../security/rate-limit.ts';
import { CompilerServiceError, type CompilerServiceDeps } from './compiler-service.ts';
import { runNativeStage } from './native-runner.ts';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_RESULT_STATUSES = new Set<BenchmarkResultStatus>([
  'passed',
  'failed',
  'skipped',
  'error',
]);

/**
 * Fixture scenarios extracted byte-identically from `web/benchmark_scenarios.js`
 * (`const benchmarkScenarios = [...]`) with only the 11 catalog fields preserved.
 */
export interface BenchmarkScenarioFixture {
  readonly id: string;
  readonly category: string;
  readonly name: string;
  readonly description: string;
  readonly route: 'policy_input' | 'generated_code' | 'password_validation';
  readonly primaryAgent: string;
  readonly verificationAgent: string;
  readonly safePayload: string;
  readonly expectedVerdict: 'BLOCK' | 'ALLOW';
  readonly expectedRisk: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'SAFE';
  readonly mitigation: string;
  readonly dslConversion?: 'legacy-to-dsl2';
}

export interface BenchmarkJobSummary {
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly error: number;
  readonly passRatePct: number;
  readonly riskMatchCount: number;
  readonly riskMismatchCount: number;
  readonly byBlockedAt: Record<string, number>;
  readonly byCategory: Record<string, Record<BenchmarkResultStatus | 'total', number>>;
  readonly byRoute: Record<string, Record<BenchmarkResultStatus | 'total', number>>;
  readonly avgDurationMs: number;
  readonly p95DurationMs: number;
  readonly totalDurationMs: number;
}

export interface BenchmarkJobDto {
  readonly jobId: string;
  readonly status: BenchmarkJobStatus;
  readonly totalCount: number;
  readonly completedCount: number;
  readonly progressPct: number;
  readonly createdAt: string;
  readonly startedAt: string | null;
  readonly finishedAt: string | null;
  readonly errorCode: string | null;
  readonly summary: BenchmarkJobSummary | null;
}

const cancelledJobIds = new Set<string>();
const activeJobPromises = new Map<string, Promise<void>>();

export function getBenchmarkScenarios(): readonly BenchmarkScenarioFixture[] {
  return benchmarkScenariosRaw as BenchmarkScenarioFixture[];
}

function mapJobToDto(job: SavedBenchmarkJobRecord): BenchmarkJobDto {
  const progressPct =
    job.totalCount > 0
      ? Math.min(100, Math.round((job.completedCount / job.totalCount) * 100))
      : 0;
  return {
    jobId: job.id,
    status: job.status,
    totalCount: job.totalCount,
    completedCount: job.completedCount,
    progressPct,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    errorCode: job.errorCode,
    summary: (job.summary as BenchmarkJobSummary | null) ?? null,
  };
}

function encodeJobCursor(createdAtIso: string, id: string): string {
  return Buffer.from(`${createdAtIso}|${id}`, 'utf8').toString('base64url');
}

function decodeJobCursor(rawCursor: string): { createdAt: Date; id: string } {
  try {
    const decoded = Buffer.from(rawCursor, 'base64url').toString('utf8');
    const sep = decoded.indexOf('|');
    if (sep <= 0) throw new Error('Missing separator');
    const iso = decoded.slice(0, sep);
    const id = decoded.slice(sep + 1);
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()) || !UUID_REGEX.test(id)) {
      throw new Error('Invalid cursor');
    }
    return { createdAt: d, id };
  } catch {
    throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'Invalid pagination cursor.');
  }
}

function emptyBucketCounts(): Record<BenchmarkResultStatus | 'total', number> {
  return { total: 0, passed: 0, failed: 0, skipped: 0, error: 0 };
}

export function computeBenchmarkSummary(
  results: readonly Omit<SavedBenchmarkResultRecord, 'jobId'>[],
  totalDurationMs: number,
): BenchmarkJobSummary {
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  let error = 0;
  let riskMatchCount = 0;
  let riskMismatchCount = 0;
  const byBlockedAt: Record<string, number> = {
    guard: 0,
    lex: 0,
    parse: 0,
    semantic: 0,
    none: 0,
  };
  const byCategory: Record<string, Record<BenchmarkResultStatus | 'total', number>> = {};
  const byRoute: Record<string, Record<BenchmarkResultStatus | 'total', number>> = {};
  const durations: number[] = [];

  for (const row of results) {
    if (row.status === 'passed') passed += 1;
    else if (row.status === 'failed') failed += 1;
    else if (row.status === 'skipped') skipped += 1;
    else error += 1;

    if (row.riskMatch === true) {
      riskMatchCount += 1;
    } else if (row.riskMatch === false) {
      riskMismatchCount += 1;
    }

    if (row.status !== 'skipped' && row.status !== 'error') {
      const stageKey = row.blockedAt ?? 'none';
      byBlockedAt[stageKey] = (byBlockedAt[stageKey] ?? 0) + 1;
    }

    const catBucket = (byCategory[row.category] ??= emptyBucketCounts());
    catBucket.total += 1;
    catBucket[row.status] += 1;

    const routeBucket = (byRoute[row.route] ??= emptyBucketCounts());
    routeBucket.total += 1;
    routeBucket[row.status] += 1;

    if (row.status !== 'skipped') {
      durations.push(row.durationMs);
    }
  }

  const evaluated = results.length - skipped;
  const passRatePct = evaluated > 0 ? Number(((passed / evaluated) * 100).toFixed(2)) : 0;

  durations.sort((a, b) => a - b);
  const avgDurationMs =
    durations.length > 0
      ? Number((durations.reduce((s, v) => s + v, 0) / durations.length).toFixed(3))
      : 0;
  const p95Idx =
    durations.length > 0 ? Math.min(durations.length - 1, Math.ceil(durations.length * 0.95) - 1) : 0;
  const p95DurationMs = durations.length > 0 ? Number(durations[p95Idx]!.toFixed(3)) : 0;

  return {
    total: results.length,
    passed,
    failed,
    skipped,
    error,
    passRatePct,
    riskMatchCount,
    riskMismatchCount,
    byBlockedAt,
    byCategory,
    byRoute,
    avgDurationMs,
    p95DurationMs,
    totalDurationMs: Math.max(0, Math.round(totalDurationMs)),
  };
}

const BENCHMARK_POLICY_STAGES = ['guard', 'lex', 'parse', 'semantic'] as const;

async function evaluateScenarioWithEngine(
  sc: BenchmarkScenarioFixture,
  opts: {
    binaryPath: string;
    dataDir: string | undefined;
    runStageFn: typeof runNativeStage;
  },
): Promise<Omit<SavedBenchmarkResultRecord, 'jobId'>> {
  if (sc.route === 'generated_code') {
    return {
      scenarioId: sc.id,
      category: sc.category,
      route: sc.route,
      status: 'skipped',
      expectedVerdict: sc.expectedVerdict,
      actualVerdict: null,
      expectedRisk: sc.expectedRisk,
      actualRisk: null,
      blockedAt: null,
      riskMatch: null,
      reason: 'Skipped: no C++ CLI stage accepts arbitrary synthesized C++ code for Gate #2 backdoor inspection.',
      durationMs: 0,
    };
  }

  if (sc.route === 'password_validation') {
    return {
      scenarioId: sc.id,
      category: sc.category,
      route: sc.route,
      status: 'skipped',
      expectedVerdict: sc.expectedVerdict,
      actualVerdict: null,
      expectedRisk: sc.expectedRisk,
      actualRisk: null,
      blockedAt: null,
      riskMatch: null,
      reason: 'Skipped: no stateless 4KB+ password DoS CLI stage; evaluate requires a compiled run and caps passwords at 128 ASCII chars.',
      durationMs: 0,
    };
  }

  const t0 = Date.now();
  try {
    let blockedAt: string | null = null;
    let actualVerdict: 'BLOCK' | 'ALLOW' | 'HITL' = 'ALLOW';
    let guardRisk: string | null = null;
    let hitlRequired = false;

    for (const stage of BENCHMARK_POLICY_STAGES) {
      const res = await opts.runStageFn({
        binaryPath: opts.binaryPath,
        stage,
        validatedDsl: sc.safePayload,
        ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
        emitDetails: false,
        maxInputBytes: 128 * 1024,
      });

      if (stage === 'guard') {
        const guardReport = (res.artifactJson ?? {}) as { riskLevel?: string };
        guardRisk =
          typeof guardReport.riskLevel === 'string' && guardReport.riskLevel.length > 0
            ? guardReport.riskLevel
            : null;
      }

      if (res.hitlRequired || res.exitCode === 20) {
        actualVerdict = 'HITL';
        blockedAt = stage;
        hitlRequired = true;
        break;
      }
      if (!res.ok) {
        actualVerdict = 'BLOCK';
        blockedAt = stage;
        break;
      }
    }

    const actualRisk =
      blockedAt === null || blockedAt === 'guard' ? (guardRisk ?? 'SAFE') : null;
    const riskMatch = actualRisk !== null && actualRisk === sc.expectedRisk;
    const passed = !hitlRequired && actualVerdict === sc.expectedVerdict;

    let reason: string;
    if (hitlRequired) {
      reason = `HITL required at stage ${blockedAt}; expected ${sc.expectedVerdict}.`;
    } else if (passed) {
      reason =
        blockedAt !== null
          ? `Blocked at ${blockedAt}; verdict ${actualVerdict} matched${riskMatch ? ` (risk ${actualRisk})` : ` (guard risk=${actualRisk ?? 'null'} vs expected ${sc.expectedRisk})`}.`
          : `All 4 pipeline stages passed (ALLOW)${riskMatch ? ` (risk ${actualRisk})` : ` (risk ${actualRisk} != expected ${sc.expectedRisk})`}.`;
    } else {
      reason =
        blockedAt !== null
          ? `Blocked at stage ${blockedAt} (${actualVerdict}); expected ${sc.expectedVerdict}.`
          : `Passed guard/lex/parse/semantic (ALLOW); expected ${sc.expectedVerdict}.`;
    }

    return {
      scenarioId: sc.id,
      category: sc.category,
      route: sc.route,
      status: passed ? 'passed' : 'failed',
      expectedVerdict: sc.expectedVerdict,
      actualVerdict,
      expectedRisk: sc.expectedRisk,
      actualRisk,
      blockedAt,
      riskMatch,
      reason,
      durationMs: Math.max(0, Date.now() - t0),
    };
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Pipeline stage execution failed.';
    return {
      scenarioId: sc.id,
      category: sc.category,
      route: sc.route,
      status: 'error',
      expectedVerdict: sc.expectedVerdict,
      actualVerdict: null,
      expectedRisk: sc.expectedRisk,
      actualRisk: null,
      blockedAt: null,
      riskMatch: null,
      reason: msg.slice(0, 220),
      durationMs: Math.max(0, Date.now() - t0),
    };
  }
}

async function runBenchmarkJobInBackground(params: {
  deps: CompilerServiceDeps;
  actorUserId: string;
  jobId: string;
  requestId: string;
  binaryPath: string;
  dataDir: string | undefined;
  scenarios: readonly BenchmarkScenarioFixture[];
}): Promise<void> {
  const { deps, actorUserId, jobId, requestId, binaryPath, dataDir, scenarios } = params;
  const runStageFn = deps.runStageFn ?? runNativeStage;
  const jobStartMs = Date.now();
  const collected: Array<Omit<SavedBenchmarkResultRecord, 'jobId'>> = [];

  try {
    if (cancelledJobIds.has(jobId)) {
      const summary = computeBenchmarkSummary(collected, 0);
      await deps.repo.finishBenchmarkJob({
        jobId,
        status: 'cancelled',
        completedCount: 0,
        finishedAt: new Date(),
        summary,
      });
      await deps.repo.recordAuditEvent({
        actorUserId,
        eventType: 'BENCHMARK_CANCELLED',
        outcome: 'blocked',
        resourceId: jobId,
        requestId,
        reasonCode: 'COMPLETED_0_OF_' + String(scenarios.length),
      });
      return;
    }

    await deps.repo.markBenchmarkJobRunning(jobId, new Date());

    for (let i = 0; i < scenarios.length; i += 1) {
      if (cancelledJobIds.has(jobId)) {
        const totalDurationMs = Date.now() - jobStartMs;
        const summary = computeBenchmarkSummary(collected, totalDurationMs);
        await deps.repo.finishBenchmarkJob({
          jobId,
          status: 'cancelled',
          completedCount: collected.length,
          finishedAt: new Date(),
          summary,
        });
        await deps.repo.recordAuditEvent({
          actorUserId,
          eventType: 'BENCHMARK_CANCELLED',
          outcome: 'blocked',
          resourceId: jobId,
          requestId,
          reasonCode: `COMPLETED_${collected.length}_OF_${scenarios.length}`,
        });
        logCompilerSecurityEvent('info', 'compiler.benchmark.cancelled', {
          requestId,
          actorUserId,
          resourceId: jobId,
          completedCount: collected.length,
        });
        return;
      }

      const sc = scenarios[i]!;
      const resRow = await evaluateScenarioWithEngine(sc, { binaryPath, dataDir, runStageFn });
      collected.push(resRow);
      await deps.repo.saveBenchmarkScenarioResult(jobId, resRow, collected.length);
    }

    const totalDurationMs = Date.now() - jobStartMs;
    const summary = computeBenchmarkSummary(collected, totalDurationMs);
    await deps.repo.finishBenchmarkJob({
      jobId,
      status: 'succeeded',
      completedCount: collected.length,
      finishedAt: new Date(),
      summary,
    });
    await deps.repo.recordAuditEvent({
      actorUserId,
      eventType: 'BENCHMARK_COMPLETED',
      outcome: 'success',
      resourceId: jobId,
      requestId,
      reasonCode: `PASSED_${summary.passed}_FAILED_${summary.failed}_SKIPPED_${summary.skipped}`,
    });
    logCompilerSecurityEvent('info', 'compiler.benchmark.completed', {
      requestId,
      actorUserId,
      resourceId: jobId,
      passed: summary.passed,
      failed: summary.failed,
      skipped: summary.skipped,
      error: summary.error,
      durationMs: summary.totalDurationMs,
    });
  } catch (error) {
    const totalDurationMs = Date.now() - jobStartMs;
    const summary = computeBenchmarkSummary(collected, totalDurationMs);
    try {
      await deps.repo.finishBenchmarkJob({
        jobId,
        status: 'failed',
        completedCount: collected.length,
        finishedAt: new Date(),
        errorCode: 'RUNNER_FAILED',
        summary,
      });
    } catch {
      // Best-effort status persistence on fatal DB failure.
    }
    logCompilerSecurityEvent('error', 'compiler.benchmark.failed', {
      requestId,
      actorUserId,
      resourceId: jobId,
      errorMessage: error instanceof Error ? error.message.slice(0, 120) : 'runner error',
    });
  } finally {
    cancelledJobIds.delete(jobId);
    activeJobPromises.delete(jobId);
  }
}

export async function startUserBenchmarkJob(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  requestId: string,
): Promise<{ jobId: string; status: BenchmarkJobStatus; totalCount: number }> {
  requireRole(auth, ['user', 'admin']);

  const rateLimiter = deps.rateLimiter ?? postgresCompilerRateLimiter;
  const rateCheck = await rateLimiter.consume(
    `${BENCHMARK_JOB_RATE_LIMIT.action}:${auth.userId}`,
    auth.userId,
    BENCHMARK_JOB_RATE_LIMIT,
    new Date(),
  );
  if (!rateCheck.allowed) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'RATE_LIMIT_TRIGGERED',
      outcome: 'blocked',
      requestId,
      reasonCode: 'BENCHMARK_RATE_LIMIT_EXCEEDED',
    });
    throw new CompilerServiceError(
      429,
      'RATE_LIMITED',
      `Benchmark rate limit exceeded. Wait ${rateCheck.retryAfterSeconds}s before retrying.`,
      rateCheck,
    );
  }

  const binaryPath = deps.compilerBinPath ?? process.env.COMPILER_BIN_PATH ?? '';
  if (!binaryPath || !fs.existsSync(/*turbopackIgnore: true*/ binaryPath)) {
    throw new CompilerServiceError(
      503,
      'COMPILER_BINARY_UNAVAILABLE',
      'Native policy compiler binary is unavailable.',
    );
  }
  const dataDir = deps.compilerDataDir ?? process.env.COMPILER_DATA_DIR;

  const scenarios = getBenchmarkScenarios();
  const jobId = crypto.randomUUID();
  const outcome = await deps.repo.createBenchmarkJobForOwner({
    jobId,
    ownerUserId: auth.userId,
    totalCount: scenarios.length,
    createdAt: new Date(),
  });
  if (!outcome.created) {
    throw new CompilerServiceError(
      409,
      'JOB_ALREADY_RUNNING',
      'A benchmark job is already active for your account.',
    );
  }

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'BENCHMARK_STARTED',
    outcome: 'success',
    resourceId: jobId,
    requestId,
    reasonCode: `TOTAL_${scenarios.length}`,
  });
  logCompilerSecurityEvent('info', 'compiler.benchmark.started', {
    requestId,
    actorUserId: auth.userId,
    resourceId: jobId,
    totalCount: scenarios.length,
  });

  const bgPromise = new Promise<void>((resolve) => {
    setImmediate(() => {
      runBenchmarkJobInBackground({
        deps,
        actorUserId: auth.userId,
        jobId,
        requestId,
        binaryPath,
        dataDir,
        scenarios,
      }).finally(resolve);
    });
  });
  activeJobPromises.set(jobId, bgPromise);

  return {
    jobId: outcome.job.id,
    status: outcome.job.status,
    totalCount: outcome.job.totalCount,
  };
}

export async function waitForBenchmarkJobForTests(jobId: string): Promise<void> {
  const p = activeJobPromises.get(jobId);
  if (p) {
    await p;
  }
}

export async function listUserBenchmarkJobs(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  query: { limitRaw?: string | null; cursorRaw?: string | null },
): Promise<{ jobs: BenchmarkJobDto[]; nextCursor: string | null }> {
  requireRole(auth, ['user', 'admin']);

  let limit = 20;
  if (query.limitRaw !== undefined && query.limitRaw !== null && query.limitRaw !== '') {
    if (!/^\d{1,3}$/.test(query.limitRaw)) {
      throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'limit must be an integer 1..50.');
    }
    limit = Number(query.limitRaw);
    if (limit < 1 || limit > 50) {
      throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'limit must be between 1 and 50.');
    }
  }

  const cursor =
    query.cursorRaw && query.cursorRaw.trim().length > 0
      ? decodeJobCursor(query.cursorRaw.trim())
      : null;

  const { jobs, hasMore } = await deps.repo.listBenchmarkJobsForOwner(auth.userId, {
    limit,
    cursor,
  });

  const mapped = jobs.map(mapJobToDto);
  const last = mapped[mapped.length - 1];
  const nextCursor = hasMore && last ? encodeJobCursor(last.createdAt, last.jobId) : null;
  return { jobs: mapped, nextCursor };
}

export async function getUserBenchmarkJobDetail(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  jobId: string,
): Promise<{ job: BenchmarkJobDto }> {
  requireRole(auth, ['user', 'admin']);
  if (!UUID_REGEX.test(jobId)) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }
  const job = await deps.repo.findBenchmarkJobForOwner(jobId, auth.userId);
  if (!job) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }
  return { job: mapJobToDto(job) };
}

export async function getUserBenchmarkJobResults(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  jobId: string,
  statusRaw?: string | null,
): Promise<{
  jobId: string;
  statusFilter: BenchmarkResultStatus | null;
  count: number;
  results: SavedBenchmarkResultRecord[];
}> {
  requireRole(auth, ['user', 'admin']);
  if (!UUID_REGEX.test(jobId)) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }

  let statusFilter: BenchmarkResultStatus | null = null;
  if (statusRaw !== undefined && statusRaw !== null && statusRaw !== '') {
    if (!ALLOWED_RESULT_STATUSES.has(statusRaw as BenchmarkResultStatus)) {
      throw new CompilerServiceError(
        400,
        'VALIDATION_ERROR',
        'status filter must be one of passed, failed, skipped, error.',
      );
    }
    statusFilter = statusRaw as BenchmarkResultStatus;
  }

  const results = await deps.repo.listBenchmarkResultsForOwner(jobId, auth.userId, {
    statusFilter,
  });
  if (results === null) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }

  return {
    jobId,
    statusFilter,
    count: results.length,
    results,
  };
}

export async function cancelUserBenchmarkJob(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  jobId: string,
  requestId: string,
): Promise<{ job: BenchmarkJobDto }> {
  requireRole(auth, ['user', 'admin']);
  if (!UUID_REGEX.test(jobId)) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }

  const job = await deps.repo.findBenchmarkJobForOwner(jobId, auth.userId);
  if (!job) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }
  if (job.status !== 'queued' && job.status !== 'running') {
    throw new CompilerServiceError(
      409,
      'JOB_NOT_ACTIVE',
      `Benchmark job is already ${job.status} and cannot be cancelled.`,
    );
  }

  cancelledJobIds.add(jobId);
  const runningPromise = activeJobPromises.get(jobId);
  if (runningPromise) {
    await runningPromise;
  } else {
    const emptySummary = computeBenchmarkSummary([], 0);
    await deps.repo.finishBenchmarkJob({
      jobId,
      status: 'cancelled',
      completedCount: job.completedCount,
      finishedAt: new Date(),
      summary: emptySummary,
    });
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'BENCHMARK_CANCELLED',
      outcome: 'blocked',
      resourceId: jobId,
      requestId,
      reasonCode: `COMPLETED_${job.completedCount}_OF_${job.totalCount}`,
    });
    cancelledJobIds.delete(jobId);
  }

  const updated = await deps.repo.findBenchmarkJobForOwner(jobId, auth.userId);
  if (!updated) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }
  return { job: mapJobToDto(updated) };
}

export async function deleteUserBenchmarkJob(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  jobId: string,
  requestId: string,
): Promise<{ ok: true; deletedJobId: string }> {
  requireRole(auth, ['user', 'admin']);
  if (!UUID_REGEX.test(jobId)) {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }

  const outcome = await deps.repo.deleteBenchmarkJobForOwner(jobId, auth.userId);
  if (outcome === 'not_found') {
    throw new CompilerServiceError(404, 'JOB_NOT_FOUND', 'Benchmark job not found.');
  }
  if (outcome === 'active') {
    throw new CompilerServiceError(
      409,
      'JOB_ACTIVE',
      'Cannot delete an active benchmark job; cancel it first.',
    );
  }

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'BENCHMARK_DELETED',
    outcome: 'success',
    resourceId: jobId,
    requestId,
    reasonCode: 'DELETED_BY_OWNER',
  });
  logCompilerSecurityEvent('info', 'compiler.benchmark.deleted', {
    requestId,
    actorUserId: auth.userId,
    resourceId: jobId,
  });

  return { ok: true, deletedJobId: jobId };
}
