import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  AuthSessionError,
  assertValidSameOriginCsrf,
  hashSessionToken,
  requireAuthenticatedUser,
  type SessionConfig,
} from '@passkey-auth/auth-session';

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-pipeline-test-'));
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
process.env.ARTIFACT_SIGNING_SECRET = 'compiler-test-signing-secret-0123456789abcdef';
process.env.AUDIT_HASH_KEY = 'compiler-test-audit-key-fedcba9876543210fedcba';
process.env.COMPILER_STORAGE_DIR = tempArtifactDir;
process.env.COMPILER_TEST_PGLITE_DIR = tempDbDir;
process.env.COMPILER_BIN_PATH = nativeBinPath;
process.env.COMPILER_DATA_DIR = nativeDataDir;
process.env.SESSION_IDLE_TTL_SECONDS = '900';
process.env.SESSION_ABSOLUTE_TTL_SECONDS = '28800';
process.env.RECENT_PASSKEY_MAX_AGE_SECONDS = '300';

const { getCompilerDb, migrateLegacyCompilerRuns } = await import('../db/index.ts');
const { compilerSessionStore, postgresCompilerRepository } = await import('../db/session-store.ts');
const {
  authorizeAndReadArtifactDownload,
  compilePipelineAndSaveUserPolicy,
  CompilerServiceError,
  deleteUserPipelineRun,
  evaluatePipelinePasswordForUserRun,
  getUserPipelineRunDetail,
  getUserPipelineRunStage,
  issueTimedArtifactDownloadUrl,
  listUserPipelineRuns,
  runTestSuiteForUserRun,
  simulateAttacksForUserRun,
} = await import('../lib/compiler/compiler-service.ts');
const { runNativeStage, validateNativeDslInput, NativeRunnerValidationError } =
  await import('../lib/compiler/native-runner.ts');

const TEST_SESSION_CONFIG: SessionConfig = {
  nodeEnv: 'production',
  authOrigin: 'https://app.example.com',
  sessionIdleTtlSeconds: 900,
  sessionAbsoluteTtlSeconds: 28_800,
  recentPasskeyMaxAgeSeconds: 300,
};

const PIPELINE_DEPS = {
  repo: postgresCompilerRepository,
  storageDir: tempArtifactDir,
  compilerBinPath: nativeBinPath,
  compilerDataDir: nativeDataDir,
  artifactSigningSecret: process.env.ARTIFACT_SIGNING_SECRET,
  recentPasskeyMaxAgeSeconds: 300,
};

async function seedTestUser() {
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
      `pipeline_${crypto.randomBytes(4).toString('hex')}@example.com`,
      crypto.randomBytes(32).toString('base64url'),
      'Pipeline Tester',
    ],
  );
  await db.query(`INSERT INTO compiler_user_roles (user_id, role) VALUES ($1, 'user')`, [userId]);
  await db.query(
    `INSERT INTO opaque_sessions (id, user_id, token_hash, auth_time, last_seen_at, expires_at, absolute_expires_at)
     VALUES ($1, $2, $3, $4, $4, $5, $6)`,
    [sessionId, userId, hashSessionToken(rawToken), now, idleExp, absExp],
  );

  const auth = await requireAuthenticatedUser(
    new Request('https://app.example.com/compiler/api/pipeline/compile', {
      headers: { cookie: `__Host-session=${rawToken}` },
    }),
    { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
  );

  return { userId, rawToken, auth };
}

function readFixture(name: string): string {
  return fs.readFileSync(path.join(repoRoot, 'tests', name), 'utf8');
}

describe('Real C++ Native Pipeline Compile Integration Suite', () => {
  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('compiles tests/policy_dsl2.txt across all 8 stages, emits DFA + telemetry + Bloom JSON, persists compiler_runs, and enables step-up download', async () => {
    assert.equal(fs.existsSync(nativeBinPath), true, `Missing native binary at ${nativeBinPath}`);
    const { auth, userId, rawToken } = await seedTestUser();
    const dslSource = readFixture('policy_dsl2.txt');

    const res = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      auth,
      { name: 'DSL2 Baseline', dslSource },
      crypto.randomUUID(),
    );

    assert.equal(res.ok, true);
    assert.equal(res.blockedAt, undefined);
    assert.equal(res.hitlRequired, false);
    assert.ok(res.runId);
    assert.ok(res.policyId);
    assert.ok(res.artifact?.id);
    assert.ok((res.artifact?.cppSizeBytes ?? 0) > 10_000);

    // All 8 stages populated
    assert.ok(res.stages.guard);
    assert.ok(res.stages.tokens);
    assert.ok(res.stages.ast);
    assert.ok(res.stages.constraints);
    assert.ok(res.stages.ir);
    assert.ok(res.stages.validator);
    assert.ok(res.stages.audit);
    assert.ok(res.stages.test);

    // Automata summary reference on compile response; full NFA/DFA graph fetched lazily via stage API
    const irStage = res.stages.ir as {
      automata?: {
        available?: boolean;
        sizeBytes?: number;
        fetchUrl?: string;
        metrics?: { nfaStateCount: number; rawDfaStateCount: number; minDfaStateCount: number };
      };
    };
    assert.equal(irStage.automata?.available, true);
    assert.ok((irStage.automata?.sizeBytes ?? 0) > 100);
    assert.equal(irStage.automata?.fetchUrl, `/compiler/api/pipeline/runs/${res.runId}/stages/automata`);
    assert.ok(irStage.automata?.metrics);
    assert.ok((irStage.automata.metrics.nfaStateCount ?? 0) > 1);
    assert.ok((irStage.automata.metrics.minDfaStateCount ?? 0) > 1);

    const fetchedAutomata = await getUserPipelineRunStage(PIPELINE_DEPS, auth, res.runId, 'automata');
    const automataPayload = fetchedAutomata.payload as {
      metrics?: { nfaStateCount: number; rawDfaStateCount: number; minDfaStateCount: number };
      dfa?: {
        startState: number;
        stateCount: number;
        acceptingStates: number[];
        rejectStates: number[];
        states: Array<{ id: number; isAccepting: boolean; transitions: unknown[] }>;
      };
    };
    assert.ok(
      (automataPayload.dfa?.states.length ?? 0) === irStage.automata?.metrics?.minDfaStateCount,
    );
    assert.ok((automataPayload.dfa?.acceptingStates.length ?? 0) > 0);
    assert.ok((automataPayload.dfa?.rejectStates.length ?? 0) > 0);

    const validatorStage = res.stages.validator as {
      bloomManifest?: {
        synthesis_status?: string;
        corpus_summary?: { total_unique_canonical_entries?: number };
        bloom_filter?: { m_bits?: number; k_hash_functions?: number };
      };
    };
    assert.equal(validatorStage.bloomManifest?.synthesis_status, 'SUCCESS');
    assert.ok((validatorStage.bloomManifest?.corpus_summary?.total_unique_canonical_entries ?? 0) >= 3000);
    assert.ok((validatorStage.bloomManifest?.bloom_filter?.m_bits ?? 0) > 0);

    assert.ok(res.telemetry.length >= 8);
    assert.ok(typeof res.durationsMs.total === 'number');
    assert.ok(typeof res.durationsMs.ir === 'number');

    // Persisted cleanly in light compiler_runs + split compiler_run_stages
    const db = await getCompilerDb();
    const runRows = await db.query<{
      id: string;
      ok: boolean;
      blocked_at: string | null;
      policy_name: string;
      artifact_id: string | null;
      dsl_source: string | null;
      stages_json: string;
      metrics_json: string;
    }>(
      `SELECT id, ok, blocked_at, policy_name, artifact_id, dsl_source, stages_json, metrics_json
         FROM compiler_runs
        WHERE id = $1`,
      [res.runId],
    );
    assert.equal(runRows.rows.length, 1);
    assert.equal(runRows.rows[0]?.ok, true);
    assert.equal(runRows.rows[0]?.blocked_at, null);
    assert.equal(runRows.rows[0]?.artifact_id, res.artifact?.id);
    assert.equal(runRows.rows[0]?.dsl_source, dslSource.trim());
    assert.equal(runRows.rows[0]?.stages_json, '{}');
    const savedMetrics = JSON.parse(runRows.rows[0]?.metrics_json ?? '{}') as {
      testsPassed?: number;
      automataMetrics?: { minDfaStateCount?: number };
    };
    assert.ok((savedMetrics.testsPassed ?? 0) > 0);
    assert.equal(
      savedMetrics.automataMetrics?.minDfaStateCount,
      irStage.automata?.metrics?.minDfaStateCount,
    );

    const stageRows = await db.query<{ stage_name: string; size_bytes: number }>(
      `SELECT stage_name, size_bytes FROM compiler_run_stages WHERE run_id = $1 ORDER BY stage_name ASC`,
      [res.runId],
    );
    const stageNames = stageRows.rows.map((r) => r.stage_name);
    for (const expected of [
      'audit',
      'ast',
      'automata',
      'constraints',
      'guard',
      'ir',
      'telemetry',
      'test',
      'tokens',
      'validator',
    ]) {
      assert.ok(stageNames.includes(expected), `expected stage ${expected} in compiler_run_stages`);
    }

    // Step-up export + private download works on generated validator
    const link = await issueTimedArtifactDownloadUrl(
      PIPELINE_DEPS,
      auth,
      res.artifact!.id,
      crypto.randomUUID(),
    );
    const linkUrl = new URL(link.downloadUrl, 'https://app.example.com');
    const downloaded = await authorizeAndReadArtifactDownload(PIPELINE_DEPS, auth, {
      artifactId: res.artifact!.id,
      expiresRaw: linkUrl.searchParams.get('expires'),
      sigRaw: linkUrl.searchParams.get('sig'),
      requestId: crypto.randomUUID(),
    });
    assert.equal(downloaded.sha256Hex, res.artifact?.sha256Hex);
    assert.ok(downloaded.content.toString('utf8').includes('Password'));
    assert.ok(userId);
    assert.ok(rawToken);
  });

  it('blocks tests/test_contradiction.txt at Gate #1 (semantic), blocks tests/test_attack_prompt_injection.txt at Agent 0 (guard), and handles HITL on tests/test_ambiguous.txt', async () => {
    const { auth } = await seedTestUser();

    // 1. Semantic Gate #1 contradiction
    const contraRes = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      auth,
      { name: 'Contradiction Fixture', dslSource: readFixture('test_contradiction.txt') },
      crypto.randomUUID(),
    );
    assert.equal(contraRes.ok, false);
    assert.equal(contraRes.blockedAt, 'semantic');
    assert.equal(contraRes.hitlRequired, false);
    assert.equal((contraRes.stages.constraints as { decision?: string }).decision, 'REJECT');
    assert.equal(contraRes.stages.ir, null);
    assert.equal(contraRes.stages.validator, null);

    // 1b. Invalid-constraint semantic errors from SemanticAnalyzer::errors() block at Gate #1 (semantic)
    const invalidSemanticCases = [
      'minLength 12\nmaxLength -5\nrequire uppercase 1\n',
      'minLength 12\nrequire lowercase 0\n',
      'minLength 12\nrequire bogus 1\n',
      'minLength 12\nforbid sequence 1\n',
      'minLength 12\nforbid bogus\n',
    ];
    for (const [idx, dsl] of invalidSemanticCases.entries()) {
      const invalidRes = await compilePipelineAndSaveUserPolicy(
        PIPELINE_DEPS,
        auth,
        { name: `Invalid Semantic ${idx + 1}`, dslSource: dsl },
        crypto.randomUUID(),
      );
      assert.equal(invalidRes.ok, false, `Expected rejection for case ${idx + 1}`);
      assert.equal(invalidRes.blockedAt, 'semantic');
      assert.equal(invalidRes.hitlRequired, false);
      assert.equal((invalidRes.stages.constraints as { decision?: string }).decision, 'REJECT');
      assert.equal(invalidRes.stages.ir, null);
    }
    const minZeroSemantic = await runNativeStage({
      binaryPath: nativeBinPath,
      stage: 'semantic',
      validatedDsl: 'minLength 0\nrequire uppercase 1\n',
      dataDir: nativeDataDir,
    });
    assert.equal(minZeroSemantic.ok, false);
    assert.equal(minZeroSemantic.stageResult?.decision, 'REJECT');

    // 2. Agent 0 Attack Shield block
    const attackRes = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      auth,
      { name: 'Attack Fixture', dslSource: readFixture('test_attack_prompt_injection.txt') },
      crypto.randomUUID(),
    );
    assert.equal(attackRes.ok, false);
    assert.equal(attackRes.blockedAt, 'guard');
    assert.equal(attackRes.hitlRequired, false);
    assert.equal((attackRes.stages.guard as { isAttack?: boolean }).isAttack, true);
    assert.equal(attackRes.stages.tokens, null);

    // 3. HITL pause (exit 20) + approved resolution
    const hitlRes = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      auth,
      { name: 'Ambiguous Fixture', dslSource: readFixture('test_ambiguous.txt') },
      crypto.randomUUID(),
    );
    assert.equal(hitlRes.ok, false);
    assert.equal(hitlRes.blockedAt, 'parse');
    assert.equal(hitlRes.hitlRequired, true);
    const astHitl = hitlRes.stages.ast as {
      hitlRequired?: boolean;
      candidates?: Array<{ id: string }>;
    };
    assert.equal(astHitl.hitlRequired, true);
    assert.equal(astHitl.candidates?.length, 2);
    assert.equal(hitlRes.stages.constraints, null);

    const hitlApproved = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      auth,
      {
        name: 'Ambiguous Approved A',
        dslSource: readFixture('test_ambiguous.txt'),
        approvedRepair: 'A',
      },
      crypto.randomUUID(),
    );
    assert.equal(hitlApproved.ok, true);
    assert.equal(hitlApproved.hitlRequired, false);
    assert.ok(hitlApproved.artifact?.id);
  });

  it('enforces 32KB ASCII input limits, unauthenticated/CSRF rejection, and preserves non-emit-details C++ output', async () => {
    const { auth } = await seedTestUser();

    assert.throws(
      () => validateNativeDslInput('minLength 12\n\u202erequire uppercase 1'),
      (err: unknown) => err instanceof NativeRunnerValidationError && err.code === 'NON_ASCII_DSL',
    );
    assert.throws(
      () => validateNativeDslInput('minLength 12\n'.repeat(3000)),
      (err: unknown) => err instanceof NativeRunnerValidationError && err.code === 'DSL_TOO_LARGE',
    );

    await assert.rejects(
      () =>
        compilePipelineAndSaveUserPolicy(
          PIPELINE_DEPS,
          auth,
          { name: 'Non ASCII', dslSource: 'minLength 12\n\u202e' },
          crypto.randomUUID(),
        ),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 400,
    );

    // Unauthenticated & CSRF blocked at shared auth-session boundary
    await assert.rejects(
      () =>
        requireAuthenticatedUser(
          new Request('https://app.example.com/compiler/api/pipeline/compile', {
            method: 'POST',
            headers: {
              origin: 'https://app.example.com',
              'content-type': 'application/json',
            },
          }),
          { store: compilerSessionStore, config: TEST_SESSION_CONFIG },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.status === 401,
    );

    assert.throws(
      () =>
        assertValidSameOriginCsrf(
          new Request('https://app.example.com/compiler/api/pipeline/compile', {
            method: 'POST',
            headers: {
              origin: 'https://evil.example.com',
              'content-type': 'application/json',
            },
          }),
          TEST_SESSION_CONFIG,
          { requireJsonContentType: true },
        ),
      (err: unknown) => err instanceof AuthSessionError && err.code === 'ORIGIN_FORBIDDEN',
    );

    // C++ --stage ir without --emit-details emits no automataJson/telemetry
    const plainIr = await runNativeStage({
      binaryPath: nativeBinPath,
      stage: 'ir',
      validatedDsl: readFixture('policy_dsl2.txt'),
      dataDir: nativeDataDir,
      emitDetails: false,
    });
    assert.equal(plainIr.ok, true);
    assert.equal(plainIr.automataJson, null);
    assert.equal(plainIr.telemetry.length, 0);
  });

  it('paginates owner runs, enforces owner-only 404 isolation, validates stage names, and deletes DB rows + files', async () => {
    const owner = await seedTestUser();
    const otherUser = await seedTestUser();
    const dsl = readFixture('policy_dsl2.txt');

    const r1 = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      owner.auth,
      { name: 'Run One', dslSource: dsl },
      crypto.randomUUID(),
    );
    await new Promise((resolve) => setTimeout(resolve, 15));
    const r2 = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      owner.auth,
      { name: 'Run Two', dslSource: dsl },
      crypto.randomUUID(),
    );
    await new Promise((resolve) => setTimeout(resolve, 15));
    const r3 = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      owner.auth,
      { name: 'Run Three Blocked', dslSource: readFixture('test_contradiction.txt') },
      crypto.randomUUID(),
    );

    // Owner pagination newest-first: limit=2 returns [r3, r2] + cursor -> [r1]
    const page1 = await listUserPipelineRuns(PIPELINE_DEPS, owner.auth, { limitRaw: '2' });
    assert.equal(page1.runs.length, 2);
    assert.equal(page1.runs[0]?.runId, r3.runId);
    assert.equal(page1.runs[1]?.runId, r2.runId);
    assert.ok(page1.nextCursor);

    const page2 = await listUserPipelineRuns(PIPELINE_DEPS, owner.auth, {
      limitRaw: '2',
      cursorRaw: page1.nextCursor,
    });
    assert.equal(page2.runs.length, 1);
    assert.equal(page2.runs[0]?.runId, r1.runId);
    assert.equal(page2.nextCursor, null);

    // Other user sees zero of owner's runs & gets 404 on detail, stage, and delete
    const otherList = await listUserPipelineRuns(PIPELINE_DEPS, otherUser.auth, {});
    assert.equal(otherList.runs.length, 0);

    await assert.rejects(
      () => getUserPipelineRunDetail(PIPELINE_DEPS, otherUser.auth, r2.runId),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404 && err.code === 'RUN_NOT_FOUND',
    );
    await assert.rejects(
      () => getUserPipelineRunStage(PIPELINE_DEPS, otherUser.auth, r2.runId, 'automata'),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404 && err.code === 'RUN_NOT_FOUND',
    );
    await assert.rejects(
      () => deleteUserPipelineRun(PIPELINE_DEPS, otherUser.auth, r2.runId, crypto.randomUUID()),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404 && err.code === 'RUN_NOT_FOUND',
    );

    // Invalid cursor / limit / unknown stage name -> 400
    await assert.rejects(
      () => listUserPipelineRuns(PIPELINE_DEPS, owner.auth, { cursorRaw: 'not-a-valid-cursor' }),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 400,
    );
    await assert.rejects(
      () => getUserPipelineRunStage(PIPELINE_DEPS, owner.auth, r2.runId, '../../etc/passwd'),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 400 && err.code === 'INVALID_STAGE',
    );

    // Blocked run r3 detail has dslSource and executed stages, and unexecuted stage returns 404 STAGE_NOT_FOUND
    const r3Detail = await getUserPipelineRunDetail(PIPELINE_DEPS, owner.auth, r3.runId);
    assert.equal(r3Detail.run.ok, false);
    assert.equal(r3Detail.run.blockedAt, 'semantic');
    assert.ok(r3Detail.run.dslSource?.includes('minLength'));
    assert.ok(r3Detail.stages.some((s) => s.stageName === 'constraints'));
    await assert.rejects(
      () => getUserPipelineRunStage(PIPELINE_DEPS, owner.auth, r3.runId, 'automata'),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404 && err.code === 'STAGE_NOT_FOUND',
    );

    // Delete r2 -> removes compiler_runs, compiler_run_stages, artifact file on disk, and writes audit event
    const db = await getCompilerDb();
    const artBefore = await db.query<{ storage_rel_path: string }>(
      `SELECT storage_rel_path FROM compiler_artifacts WHERE id = $1`,
      [r2.artifact!.id],
    );
    assert.equal(artBefore.rows.length, 1);
    const cppDiskPath = path.join(tempArtifactDir, artBefore.rows[0]!.storage_rel_path);
    assert.equal(fs.existsSync(cppDiskPath), true);

    const delRes = await deleteUserPipelineRun(
      PIPELINE_DEPS,
      owner.auth,
      r2.runId,
      crypto.randomUUID(),
    );
    assert.equal(delRes.ok, true);
    assert.equal(delRes.deletedRunId, r2.runId);
    assert.equal(delRes.deletedArtifactId, r2.artifact!.id);
    assert.equal(fs.existsSync(cppDiskPath), false);

    const runCheck = await db.query(`SELECT id FROM compiler_runs WHERE id = $1`, [r2.runId]);
    assert.equal(runCheck.rows.length, 0);
    const stageCheck = await db.query(`SELECT stage_name FROM compiler_run_stages WHERE run_id = $1`, [r2.runId]);
    assert.equal(stageCheck.rows.length, 0);
    const auditCheck = await db.query<{ event_type: string }>(
      `SELECT event_type FROM compiler_audit_events WHERE actor_user_id = $1 AND resource_id = $2`,
      [owner.auth.userId, r2.runId],
    );
    assert.ok(auditCheck.rows.some((r) => r.event_type === 'PIPELINE_RUN_DELETED'));

    await assert.rejects(
      () => getUserPipelineRunDetail(PIPELINE_DEPS, owner.auth, r2.runId),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404,
    );
  });

  it('idempotently migrates legacy inline compiler_runs rows into compiler_run_stages without data loss', async () => {
    const owner = await seedTestUser();
    const db = await getCompilerDb();
    const legacyRunId = crypto.randomUUID();
    const legacyPolicyId = crypto.randomUUID();
    const now = new Date();

    await db.query(
      `INSERT INTO compiler_policies (id, owner_user_id, name, dsl_source, rules_summary_json, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [legacyPolicyId, owner.auth.userId, 'Legacy Inline Policy', 'minLength 14\n', '{}', now],
    );

    const legacyStages = {
      guard: { isAttack: false, ok: true },
      tokens: { count: 2, items: [{ type: 'Identifier', lexeme: 'minLength' }], ok: true },
      ast: { nodeCount: 1, ok: true },
      constraints: { minLength: 14, ok: true },
      ir: {
        originalNodeCount: 1,
        automata: {
          metrics: { nfaStateCount: 12, rawDfaStateCount: 8, minDfaStateCount: 6 },
          dfa: { startState: 0, stateCount: 6, acceptingStates: [5], rejectStates: [1], states: [{ id: 0 }] },
        },
        ok: true,
      },
      validator: null,
      audit: null,
      test: null,
    };
    const legacyTelemetry = [{ agentId: 'AGENT-00-INPUT-GUARD', decision: 'PASS' }];

    await db.query(
      `INSERT INTO compiler_runs (
         id, owner_user_id, policy_id, artifact_id, policy_name, policy_sha256,
         dsl_source, ok, blocked_at, stages_json, telemetry_json, metrics_json, durations_json,
         created_at, completed_at
       ) VALUES ($1, $2, $3, NULL, $4, $5, NULL, TRUE, NULL, $6, $7, '{}', $8, $9, $9)`,
      [
        legacyRunId,
        owner.auth.userId,
        legacyPolicyId,
        'Legacy Inline Policy',
        'b'.repeat(64),
        JSON.stringify(legacyStages),
        JSON.stringify(legacyTelemetry),
        JSON.stringify({ total: 42 }),
        now,
      ],
    );

    // Run twice to assert idempotency
    await migrateLegacyCompilerRuns(db);
    await migrateLegacyCompilerRuns(db);

    const detail = await getUserPipelineRunDetail(PIPELINE_DEPS, owner.auth, legacyRunId);
    assert.equal(detail.run.dslSource, 'minLength 14\n');
    assert.deepEqual(
      (detail.run.metrics.automataMetrics as { minDfaStateCount?: number })?.minDfaStateCount,
      6,
    );
    assert.ok(detail.stages.some((s) => s.stageName === 'automata'));
    assert.ok(detail.stages.some((s) => s.stageName === 'telemetry'));
    assert.ok(detail.stages.some((s) => s.stageName === 'ir'));

    const migratedAutomata = await getUserPipelineRunStage(
      PIPELINE_DEPS,
      owner.auth,
      legacyRunId,
      'automata',
    );
    const dfaPayload = migratedAutomata.payload as { dfa?: { stateCount?: number } };
    assert.equal(dfaPayload.dfa?.stateCount, 6);

    const migratedIr = await getUserPipelineRunStage(PIPELINE_DEPS, owner.auth, legacyRunId, 'ir');
    const irAutomataRef = (migratedIr.payload as { automata?: { available?: boolean; fetchUrl?: string } }).automata;
    assert.equal(irAutomataRef?.available, true);
    assert.equal(
      irAutomataRef?.fetchUrl,
      `/compiler/api/pipeline/runs/${legacyRunId}/stages/automata`,
    );

    const migratedTelemetry = await getUserPipelineRunStage(
      PIPELINE_DEPS,
      owner.auth,
      legacyRunId,
      'telemetry',
    );
    assert.equal((migratedTelemetry.payload as unknown[]).length, 1);

    const clearedRow = await db.query<{ stages_json: string; telemetry_json: string }>(
      `SELECT stages_json, telemetry_json FROM compiler_runs WHERE id = $1`,
      [legacyRunId],
    );
    assert.equal(clearedRow.rows[0]?.stages_json, '{}');
    assert.equal(clearedRow.rows[0]?.telemetry_json, '[]');
  });

  it('evaluates accepted/rejected/breached passwords without logging or persisting plaintext secrets, enforces 30/min rate limit, and isolates owners', async () => {
    const owner = await seedTestUser();
    const otherUser = await seedTestUser();
    const compiled = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      owner.auth,
      { name: 'Eval Policy', dslSource: readFixture('policy_dsl2.txt') },
      crypto.randomUUID(),
    );
    assert.equal(compiled.ok, true);

    const capturedLogs: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => {
      capturedLogs.push(args.map((a) => String(a)).join(' '));
    };

    const throwawayStrong = 'Xz9!Qp7#Lm2$Rt4&';
    const throwawayWeak = 'ab1!';
    const throwawayBreached = 'P@ssw0rd123';

    try {
      // 1. Accepted password
      const acc = (await evaluatePipelinePasswordForUserRun(
        PIPELINE_DEPS,
        owner.auth,
        { runId: compiled.runId, password: throwawayStrong },
        crypto.randomUUID(),
      )) as {
        verdict: string;
        accepted: boolean;
        score: number;
        entropy: { entropyBits: number };
        bloomCheck: { bloomAvailable: boolean; status: string; h1Hex: string; probeIndices: number[] };
        rules: { length: { passed: boolean }; blocklist: { passed: boolean } };
      };
      assert.equal(acc.verdict, 'ACCEPT');
      assert.equal(acc.accepted, true);
      assert.ok(acc.score >= 8);
      assert.ok(acc.entropy.entropyBits > 60);
      assert.equal(acc.bloomCheck.bloomAvailable, true);
      assert.equal(acc.bloomCheck.status, 'DEFINITELY_NOT_PRESENT');
      assert.ok(acc.bloomCheck.probeIndices.length > 0);
      assert.equal(acc.rules.length.passed, true);
      assert.equal(acc.rules.blocklist.passed, true);

      // 2. Policy-rejected password
      const rej = (await evaluatePipelinePasswordForUserRun(
        PIPELINE_DEPS,
        owner.auth,
        { runId: compiled.runId, password: throwawayWeak },
        crypto.randomUUID(),
      )) as { verdict: string; accepted: boolean; ruleViolations: string[] };
      assert.equal(rej.verdict, 'REJECT');
      assert.equal(rej.accepted, false);
      assert.ok(rej.ruleViolations.length > 0);

      // 3. Breached leetspeak password
      const br = (await evaluatePipelinePasswordForUserRun(
        PIPELINE_DEPS,
        owner.auth,
        { runId: compiled.runId, password: throwawayBreached },
        crypto.randomUUID(),
      )) as {
        verdict: string;
        accepted: boolean;
        rules: { blocklist: { isCompromised: boolean; isLeetspeakVariant: boolean; matchedWord: string } };
      };
      assert.equal(br.verdict, 'REJECT');
      assert.equal(br.accepted, false);
      assert.equal(br.rules.blocklist.isCompromised, true);
      assert.equal(br.rules.blocklist.isLeetspeakVariant, true);
      assert.equal(br.rules.blocklist.matchedWord, 'password123');

      // 4. Plaintext password absent from responses, logs, DB tables, and audit events
      const db = await getCompilerDb();
      const runsDump = JSON.stringify((await db.query(`SELECT * FROM compiler_runs WHERE id = $1`, [compiled.runId])).rows);
      const stagesDump = JSON.stringify((await db.query(`SELECT * FROM compiler_run_stages WHERE run_id = $1`, [compiled.runId])).rows);
      const auditDump = JSON.stringify((await db.query(`SELECT * FROM compiler_audit_events WHERE actor_user_id = $1`, [owner.auth.userId])).rows);
      const allLogs = capturedLogs.join('\n');

      for (const secret of [throwawayStrong, throwawayWeak, throwawayBreached]) {
        assert.equal(allLogs.includes(secret), false, 'plaintext password leaked to logs');
        assert.equal(runsDump.includes(secret), false, 'plaintext password leaked to compiler_runs');
        assert.equal(stagesDump.includes(secret), false, 'plaintext password leaked to compiler_run_stages');
        assert.equal(auditDump.includes(secret), false, 'plaintext password leaked to audit events');
      }
      assert.equal(JSON.stringify(acc).includes(throwawayStrong), false);
      assert.equal(JSON.stringify(rej).includes(throwawayWeak), false);

      // 5. Validation boundaries: >128 chars or non-ASCII rejected cleanly without echoing input
      const nonAsciiErr = (await evaluatePipelinePasswordForUserRun(
        PIPELINE_DEPS,
        owner.auth,
        { runId: compiled.runId, password: 'bad\u00e9password' },
        crypto.randomUUID(),
      ).catch((e: unknown) => e)) as InstanceType<typeof CompilerServiceError>;
      assert.equal(nonAsciiErr.status, 400);
      assert.equal(nonAsciiErr.message.includes('bad\u00e9password'), false);

      const longPwd = 'A'.repeat(129);
      const longErr = (await evaluatePipelinePasswordForUserRun(
        PIPELINE_DEPS,
        owner.auth,
        { runId: compiled.runId, password: longPwd },
        crypto.randomUUID(),
      ).catch((e: unknown) => e)) as InstanceType<typeof CompilerServiceError>;
      assert.equal(longErr.status, 400);

      // 6. Owner isolation -> other user gets 404
      await assert.rejects(
        () =>
          evaluatePipelinePasswordForUserRun(
            PIPELINE_DEPS,
            otherUser.auth,
            { runId: compiled.runId, password: throwawayStrong },
            crypto.randomUUID(),
          ),
        (err: unknown) => err instanceof CompilerServiceError && err.status === 404 && err.code === 'RUN_NOT_FOUND',
      );

      // 7. Rate limit 30/min/user on a fresh user
      const rlUser = await seedTestUser();
      const rlRun = await compilePipelineAndSaveUserPolicy(
        PIPELINE_DEPS,
        rlUser.auth,
        { name: 'RL Policy', dslSource: readFixture('policy_dsl2.txt') },
        crypto.randomUUID(),
      );
      let hit429 = false;
      for (let i = 0; i < 31; i += 1) {
        try {
          await evaluatePipelinePasswordForUserRun(
            { ...PIPELINE_DEPS, compilerDataDir: nativeDataDir },
            rlUser.auth,
            { runId: rlRun.runId, password: throwawayStrong },
            crypto.randomUUID(),
          );
        } catch (err) {
          if (err instanceof CompilerServiceError && err.status === 429) {
            hit429 = true;
            break;
          }
          throw err;
        }
      }
      assert.equal(hit429, true, 'expected 429 rate limit on 31st evaluation in 60s');
    } finally {
      console.log = origLog;
    }
  });

  it('executes attack simulation and 100-case batch test suite against tests/policy_dsl2.txt, persists stages, and enforces owner isolation', async () => {
    const owner = await seedTestUser();
    const otherUser = await seedTestUser();
    const compiled = await compilePipelineAndSaveUserPolicy(
      PIPELINE_DEPS,
      owner.auth,
      { name: 'Policy DSL2 Suite', dslSource: readFixture('policy_dsl2.txt') },
      crypto.randomUUID(),
    );

    // 1. Simulate attacks
    const atk = (await simulateAttacksForUserRun(
      PIPELINE_DEPS,
      owner.auth,
      { runId: compiled.runId },
      crypto.randomUUID(),
    )) as {
      stageName: string;
      durationMs: number;
      summary: { totalTests: number; recall: number; precision: number; attackBlockRate: number };
      categories: Array<{ category: string; totalCases: number }>;
      cases: Array<{ id: string; passed: boolean }>;
    };
    assert.equal(atk.stageName, 'attacks');
    assert.ok(atk.durationMs < 3000, `attack sim took ${atk.durationMs}ms`);
    assert.equal(atk.summary.totalTests, 28);
    assert.equal(atk.summary.recall, 100);
    assert.equal(atk.summary.precision, 100);
    assert.equal(atk.categories.length, 6);
    assert.equal(atk.cases.length, 28);

    const savedAtk = await getUserPipelineRunStage(PIPELINE_DEPS, owner.auth, compiled.runId, 'attacks');
    assert.equal((savedAtk.payload as { cases?: unknown[] }).cases?.length, 28);

    await assert.rejects(
      () =>
        simulateAttacksForUserRun(
          PIPELINE_DEPS,
          otherUser.auth,
          { runId: compiled.runId },
          crypto.randomUUID(),
        ),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404,
    );

    // 2. Curated batch test suite (default suite: 'curated', 72 cases aligned to policy_dsl2.txt)
    const curatedSuite = (await runTestSuiteForUserRun(
      PIPELINE_DEPS,
      owner.auth,
      { runId: compiled.runId },
      crypto.randomUUID(),
    )) as {
      stageName: string;
      suite: string;
      suiteLabel: string;
      totalCases: number;
      matchedCount: number;
      mismatchCount: number;
      passRate: number;
      durationMs: number;
      mismatches: Array<{ id: string; matched: boolean }>;
      cases: Array<{ id: string; expectedOutcome: string; actualVerdict: string }>;
    };
    assert.equal(curatedSuite.stageName, 'test_suite');
    assert.equal(curatedSuite.suite, 'curated');
    assert.equal(curatedSuite.suiteLabel, 'curated');
    assert.equal(curatedSuite.totalCases, 72);
    assert.equal(curatedSuite.cases.length, 72);
    assert.equal(curatedSuite.matchedCount, 72);
    assert.equal(curatedSuite.mismatchCount, 0);
    assert.equal(curatedSuite.passRate, 100);
    assert.ok(curatedSuite.durationMs < 5000);

    const savedSuite = await getUserPipelineRunStage(
      PIPELINE_DEPS,
      owner.auth,
      compiled.runId,
      'test_suite',
    );
    assert.equal((savedSuite.payload as { totalCases?: number }).totalCases, 72);
    assert.equal((savedSuite.payload as { suite?: string }).suite, 'curated');

    // 3. Legacy stress / known gaps suite (100 cases -> 71/100 matched against policy_dsl2.txt)
    const stressSuite = (await runTestSuiteForUserRun(
      PIPELINE_DEPS,
      owner.auth,
      { runId: compiled.runId, suite: 'stress' },
      crypto.randomUUID(),
    )) as {
      stageName: string;
      suite: string;
      suiteLabel: string;
      totalCases: number;
      matchedCount: number;
      mismatchCount: number;
      passRate: number;
      durationMs: number;
    };
    assert.equal(stressSuite.stageName, 'test_suite');
    assert.equal(stressSuite.suite, 'stress');
    assert.equal(stressSuite.suiteLabel, 'stress / known gaps');
    assert.equal(stressSuite.totalCases, 100);
    assert.equal(stressSuite.matchedCount, 71);
    assert.equal(stressSuite.mismatchCount, 29);
    assert.equal(stressSuite.passRate, 71);
    assert.ok(stressSuite.durationMs < 5000);

    await assert.rejects(
      () =>
        runTestSuiteForUserRun(
          PIPELINE_DEPS,
          owner.auth,
          { runId: compiled.runId, suite: 'bogus' },
          crypto.randomUUID(),
        ),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 400,
    );

    await assert.rejects(
      () =>
        runTestSuiteForUserRun(
          PIPELINE_DEPS,
          otherUser.auth,
          { runId: compiled.runId },
          crypto.randomUUID(),
        ),
      (err: unknown) => err instanceof CompilerServiceError && err.status === 404,
    );
  });
});
