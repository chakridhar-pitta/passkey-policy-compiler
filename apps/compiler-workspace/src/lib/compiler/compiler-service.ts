import crypto from 'node:crypto';
import fs from 'node:fs';
import { z } from 'zod';
import {
  type AuthorizationContext,
  AuthSessionError,
  requireRecentPasskeyVerification,
  requireRole,
} from '@passkey-auth/auth-session';
import {
  type AdminDiagnosticsSummary,
  type CompilerRunStageIndexItem,
  type CompilerRunStageInput,
  type CompilerWorkspaceRepository,
  type SafeCompilerAuditRow,
  type SavedCompilerRunRecord,
  type SavedPolicyRecord,
} from '../../db/session-store.ts';
import {
  createTimedArtifactSignature,
  DOWNLOAD_LINK_TTL_SECONDS,
  readPrivateValidatorArtifact,
  resolveContainmentPath,
  resolvePrivateStorageRoot,
  verifyTimedArtifactSignature,
  writePrivateValidatorArtifact,
} from './artifact-store.ts';
import {
  ARTIFACT_EXPORT_RATE_LIMIT,
  COMPILE_RATE_LIMIT,
  type CompilerRateLimitPolicy,
  type CompilerRateLimitResult,
  type CompilerRateLimitStore,
  PASSWORD_EVALUATE_RATE_LIMIT,
  postgresCompilerRateLimiter,
} from '../security/rate-limit.ts';
import { logCompilerSecurityEvent } from '../security/logger.ts';
import {
  type AgentTelemetryRecord,
  MAX_NATIVE_DSL_BYTES,
  type NativeCompilerStage,
  NativeRunnerValidationError,
  runNativeEvaluatePassword,
  runNativeSimulateAttacks,
  runNativeStage,
  runNativeTestSuiteBatch,
  validateCandidatePassword,
  validateNativeDslInput,
} from './native-runner.ts';
import { getPreparedTestSuiteCases } from './test-suite-cases.ts';
import {
  type CompiledPolicyIr,
  compilePolicyDslStrict,
  compilePolicyRequestSchema,
  PolicyValidationError,
} from './policy-dsl.ts';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const activeCompilesByUser = new Map<string, number>();
const MAX_CONCURRENT_COMPILES_PER_USER = 2;

export class CompilerServiceError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly rateLimit: CompilerRateLimitResult | undefined;

  constructor(status: number, code: string, message: string, rateLimit?: CompilerRateLimitResult) {
    super(message);
    this.name = 'CompilerServiceError';
    this.status = status;
    this.code = code;
    this.rateLimit = rateLimit;
  }
}

export interface CompilerServiceDeps {
  readonly repo: CompilerWorkspaceRepository;
  readonly storageDir?: string;
  readonly compilerBinPath?: string;
  readonly compilerDataDir?: string;
  readonly runStageFn?: typeof runNativeStage;
  readonly runEvaluateFn?: typeof runNativeEvaluatePassword;
  readonly runAttacksFn?: typeof runNativeSimulateAttacks;
  readonly runTestSuiteFn?: typeof runNativeTestSuiteBatch;
  readonly artifactSigningSecret: string;
  readonly recentPasskeyMaxAgeSeconds: number;
  readonly rateLimiter?: CompilerRateLimitStore;
}

export interface CompilePolicyResult {
  readonly policy: SavedPolicyRecord;
  readonly ir: CompiledPolicyIr;
  readonly artifact: {
    readonly id: string;
    readonly cppSizeBytes: number;
    readonly sha256Hex: string;
  };
}

/**
 * Compiles validated Policy DSL strictly server-side, stores generated validator C++ outside `public/`,
 * enforces per-user concurrency bounds, and logs safe audit events without policy source contents.
 */
export async function compileAndSaveUserPolicy(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  rawBody: unknown,
  requestId: string,
): Promise<CompilePolicyResult> {
  requireRole(auth, ['user', 'admin']);

  const rateLimiter = deps.rateLimiter ?? postgresCompilerRateLimiter;
  const rateCheck = await rateLimiter.consume(
    `${COMPILE_RATE_LIMIT.action}:${auth.userId}`,
    auth.userId,
    COMPILE_RATE_LIMIT,
    new Date(),
  );
  if (!rateCheck.allowed) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'RATE_LIMIT_TRIGGERED',
      outcome: 'blocked',
      requestId,
      reasonCode: 'COMPILE_RATE_LIMIT_EXCEEDED',
    });
    logCompilerSecurityEvent('warn', 'compiler.compile.rate_limited', {
      requestId,
      actorUserId: auth.userId,
      retryAfterSeconds: rateCheck.retryAfterSeconds,
    });
    throw new CompilerServiceError(
      429,
      'RATE_LIMITED',
      `Compilation rate limit exceeded. Wait ${rateCheck.retryAfterSeconds}s before retrying.`,
      rateCheck,
    );
  }

  const parsed = compilePolicyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'SUSPICIOUS_INPUT_BLOCKED',
      outcome: 'blocked',
      requestId,
      reasonCode: 'SCHEMA_VALIDATION_ERROR',
    });
    logCompilerSecurityEvent('warn', 'compiler.compile.validation_rejected', {
      requestId,
      actorUserId: auth.userId,
      reasonCode: 'SCHEMA_VALIDATION_ERROR',
    });
    throw new CompilerServiceError(
      400,
      'VALIDATION_ERROR',
      parsed.error.issues[0]?.message ?? 'Invalid policy compilation input.',
    );
  }

  const currentCount = activeCompilesByUser.get(auth.userId) ?? 0;
  if (currentCount >= MAX_CONCURRENT_COMPILES_PER_USER) {
    throw new CompilerServiceError(
      429,
      'CONCURRENCY_LIMIT_EXCEEDED',
      'Too many concurrent compilations active for your account.',
    );
  }

  activeCompilesByUser.set(auth.userId, currentCount + 1);
  try {
    let compiled: { ir: CompiledPolicyIr; generatedCpp: string };
    try {
      compiled = compilePolicyDslStrict(parsed.data.dslSource);
    } catch (error) {
      const reasonCode =
        error instanceof PolicyValidationError ? error.reasonCode : 'DSL_PARSE_ERROR';
      await deps.repo.recordAuditEvent({
        actorUserId: auth.userId,
        eventType: 'SUSPICIOUS_INPUT_BLOCKED',
        outcome: 'blocked',
        requestId,
        reasonCode,
      });
      logCompilerSecurityEvent('warn', 'compiler.compile.dsl_rejected', {
        requestId,
        actorUserId: auth.userId,
        reasonCode,
      });
      throw new CompilerServiceError(
        400,
        'VALIDATION_ERROR',
        error instanceof Error ? error.message : 'Invalid policy DSL.',
      );
    }

    const policyId = crypto.randomUUID();
    const artifactId = crypto.randomUUID();
    const storageRoot = resolvePrivateStorageRoot(deps.storageDir);
    const written = writePrivateValidatorArtifact({
      storageRoot,
      ownerUserId: auth.userId,
      artifactId,
      generatedCpp: compiled.generatedCpp,
    });

    const policy = await deps.repo.savePolicyAndArtifact({
      policyId,
      artifactId,
      ownerUserId: auth.userId,
      name: parsed.data.name,
      dslSource: parsed.data.dslSource,
      rulesSummaryJson: JSON.stringify(compiled.ir),
      storageRelPath: written.storageRelPath,
      cppSizeBytes: written.cppSizeBytes,
      sha256Hex: written.sha256Hex,
    });

    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'POLICY_COMPILED',
      outcome: 'success',
      resourceId: policy.id,
      requestId,
      reasonCode: 'STRICT_SERVER_COMPILE',
    });
    logCompilerSecurityEvent('info', 'compiler.compile.succeeded', {
      requestId,
      actorUserId: auth.userId,
      resourceId: policy.id,
      artifactId,
      cppSizeBytes: written.cppSizeBytes,
    });

    return {
      policy,
      ir: compiled.ir,
      artifact: {
        id: artifactId,
        cppSizeBytes: written.cppSizeBytes,
        sha256Hex: written.sha256Hex,
      },
    };
  } finally {
    const remaining = Math.max(0, (activeCompilesByUser.get(auth.userId) ?? 1) - 1);
    if (remaining === 0) {
      activeCompilesByUser.delete(auth.userId);
    } else {
      activeCompilesByUser.set(auth.userId, remaining);
    }
  }
}

export async function listOwnerPolicies(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
): Promise<{ policies: SavedPolicyRecord[]; auditEvents: SafeCompilerAuditRow[] }> {
  requireRole(auth, ['user', 'admin']);
  const [policies, auditEvents] = await Promise.all([
    deps.repo.listPoliciesForOwner(auth.userId),
    deps.repo.listAuditEventsForActor(auth.userId, 15),
  ]);
  return { policies, auditEvents };
}

/**
 * Mints a short-lived HMAC-signed download URL strictly for the artifact owner after
 * enforcing fresh passkey verification (`requireRecentPasskeyVerification`).
 */
export async function issueTimedArtifactDownloadUrl(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  artifactId: string,
  requestId: string,
  now: Date = new Date(),
): Promise<{ downloadUrl: string; expiresAt: string }> {
  requireRole(auth, ['user', 'admin']);
  requireRecentPasskeyVerification(auth, deps.recentPasskeyMaxAgeSeconds, now);

  const rateLimiter = deps.rateLimiter ?? postgresCompilerRateLimiter;
  const rateCheck = await rateLimiter.consume(
    `${ARTIFACT_EXPORT_RATE_LIMIT.action}:${auth.userId}`,
    auth.userId,
    ARTIFACT_EXPORT_RATE_LIMIT,
    now,
  );
  if (!rateCheck.allowed) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'RATE_LIMIT_TRIGGERED',
      outcome: 'blocked',
      resourceId: UUID_REGEX.test(artifactId) ? artifactId : null,
      requestId,
      reasonCode: 'ARTIFACT_EXPORT_RATE_LIMIT_EXCEEDED',
    });
    logCompilerSecurityEvent('warn', 'compiler.artifact_export.rate_limited', {
      requestId,
      actorUserId: auth.userId,
      retryAfterSeconds: rateCheck.retryAfterSeconds,
    });
    throw new CompilerServiceError(
      429,
      'RATE_LIMITED',
      `Artifact export rate limit exceeded. Wait ${rateCheck.retryAfterSeconds}s before retrying.`,
      rateCheck,
    );
  }

  if (!UUID_REGEX.test(artifactId)) {
    throw new CompilerServiceError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
  }

  const artifact = await deps.repo.findArtifactById(artifactId);
  if (!artifact) {
    throw new CompilerServiceError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
  }

  if (artifact.ownerUserId !== auth.userId) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'ARTIFACT_EXPORT_DENIED',
      outcome: 'blocked',
      resourceId: artifactId,
      requestId,
      reasonCode: 'CROSS_USER_ACCESS_BLOCKED',
    });
    logCompilerSecurityEvent('warn', 'compiler.artifact_export.cross_user_blocked', {
      requestId,
      actorUserId: auth.userId,
      resourceId: artifactId,
    });
    throw new AuthSessionError(
      403,
      'FORBIDDEN',
      'You do not have permission to access another user’s artifact.',
    );
  }

  const expiresEpochSeconds = Math.floor(now.getTime() / 1000) + DOWNLOAD_LINK_TTL_SECONDS;
  const sig = createTimedArtifactSignature({
    artifactId: artifact.id,
    ownerUserId: auth.userId,
    expiresEpochSeconds,
    signingSecret: deps.artifactSigningSecret,
  });

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'ARTIFACT_EXPORT_LINK_ISSUED',
    outcome: 'success',
    resourceId: artifact.id,
    requestId,
  });
  logCompilerSecurityEvent('info', 'compiler.artifact_export.link_issued', {
    requestId,
    actorUserId: auth.userId,
    resourceId: artifact.id,
  });

  return {
    downloadUrl: `/compiler/api/artifacts/${encodeURIComponent(artifact.id)}/download?expires=${expiresEpochSeconds}&sig=${encodeURIComponent(sig)}`,
    expiresAt: new Date(expiresEpochSeconds * 1000).toISOString(),
  };
}

/**
 * Serves a generated validator artifact strictly to its authenticated owner with a valid
 * unexpired HMAC signature and fresh passkey verification.
 */
export async function authorizeAndReadArtifactDownload(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  input: {
    artifactId: string;
    expiresRaw: string | null;
    sigRaw: string | null;
    requestId: string;
    now?: Date;
  },
): Promise<{ filename: string; content: Buffer; sha256Hex: string }> {
  const now = input.now ?? new Date();
  requireRole(auth, ['user', 'admin']);
  requireRecentPasskeyVerification(auth, deps.recentPasskeyMaxAgeSeconds, now);

  const rateLimiter = deps.rateLimiter ?? postgresCompilerRateLimiter;
  const rateCheck = await rateLimiter.consume(
    `${ARTIFACT_EXPORT_RATE_LIMIT.action}:${auth.userId}`,
    auth.userId,
    ARTIFACT_EXPORT_RATE_LIMIT,
    now,
  );
  if (!rateCheck.allowed) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'RATE_LIMIT_TRIGGERED',
      outcome: 'blocked',
      resourceId: UUID_REGEX.test(input.artifactId) ? input.artifactId : null,
      requestId: input.requestId,
      reasonCode: 'ARTIFACT_EXPORT_RATE_LIMIT_EXCEEDED',
    });
    logCompilerSecurityEvent('warn', 'compiler.artifact_download.rate_limited', {
      requestId: input.requestId,
      actorUserId: auth.userId,
      retryAfterSeconds: rateCheck.retryAfterSeconds,
    });
    throw new CompilerServiceError(
      429,
      'RATE_LIMITED',
      `Artifact export rate limit exceeded. Wait ${rateCheck.retryAfterSeconds}s before retrying.`,
      rateCheck,
    );
  }

  if (!UUID_REGEX.test(input.artifactId)) {
    throw new CompilerServiceError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
  }

  const artifact = await deps.repo.findArtifactById(input.artifactId);
  if (!artifact) {
    throw new CompilerServiceError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
  }

  if (artifact.ownerUserId !== auth.userId) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'ARTIFACT_DOWNLOAD_DENIED',
      outcome: 'blocked',
      resourceId: input.artifactId,
      requestId: input.requestId,
      reasonCode: 'CROSS_USER_ACCESS_BLOCKED',
    });
    throw new AuthSessionError(
      403,
      'FORBIDDEN',
      'You do not have permission to download another user’s artifact.',
    );
  }

  const expiresNum = input.expiresRaw ? Number(input.expiresRaw) : NaN;
  const sigValid =
    typeof input.sigRaw === 'string' &&
    verifyTimedArtifactSignature({
      artifactId: artifact.id,
      ownerUserId: auth.userId,
      expiresEpochSeconds: expiresNum,
      signature: input.sigRaw,
      signingSecret: deps.artifactSigningSecret,
      nowEpochSeconds: Math.floor(now.getTime() / 1000),
    });

  if (!sigValid) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'ARTIFACT_DOWNLOAD_DENIED',
      outcome: 'blocked',
      resourceId: artifact.id,
      requestId: input.requestId,
      reasonCode: 'INVALID_OR_EXPIRED_DOWNLOAD_TOKEN',
    });
    logCompilerSecurityEvent('warn', 'compiler.artifact_download.signature_rejected', {
      requestId: input.requestId,
      actorUserId: auth.userId,
      resourceId: artifact.id,
    });
    throw new AuthSessionError(
      403,
      'FORBIDDEN',
      'Download link is expired or invalid. Generate a new export link.',
    );
  }

  const storageRoot = resolvePrivateStorageRoot(deps.storageDir);
  const content = readPrivateValidatorArtifact(storageRoot, artifact.storageRelPath);

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'ARTIFACT_DOWNLOADED',
    outcome: 'success',
    resourceId: artifact.id,
    requestId: input.requestId,
  });
  logCompilerSecurityEvent('info', 'compiler.artifact_download.succeeded', {
    requestId: input.requestId,
    actorUserId: auth.userId,
    resourceId: artifact.id,
  });

  return {
    filename: `validator-${artifact.id.slice(0, 8)}.cpp`,
    content,
    sha256Hex: artifact.sha256Hex,
  };
}

export async function getAdminGovernanceDiagnostics(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  requestId: string,
): Promise<AdminDiagnosticsSummary> {
  try {
    requireRole(auth, ['admin']);
  } catch (error) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'ADMIN_ACCESS_DENIED',
      outcome: 'blocked',
      requestId,
      reasonCode: 'INSUFFICIENT_ROLE',
    });
    throw error;
  }

  const summary = await deps.repo.getAdminDiagnostics();
  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'ADMIN_DIAGNOSTICS_VIEWED',
    outcome: 'success',
    requestId,
  });
  return summary;
}

const PIPELINE_STAGE_ORDER: readonly NativeCompilerStage[] = [
  'guard',
  'lex',
  'parse',
  'semantic',
  'ir',
  'codegen',
  'audit',
  'test',
];

export const compilePipelineRequestSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, 'Policy name is required.')
    .max(64, 'Policy name must be 64 characters or fewer.')
    .regex(/^[A-Za-z0-9 _.-]+$/, 'Policy name contains unsupported characters.'),
  dslSource: z
    .string()
    .trim()
    .min(1, 'Policy DSL input is required.')
    .max(MAX_NATIVE_DSL_BYTES, `Policy DSL must not exceed ${MAX_NATIVE_DSL_BYTES} bytes.`),
  approvedRepair: z.enum(['A', 'B']).optional(),
});

export interface PipelineCompileResult {
  readonly runId: string;
  readonly ok: boolean;
  readonly blockedAt?: NativeCompilerStage;
  readonly hitlRequired: boolean;
  readonly policyId?: string;
  readonly artifact?: {
    readonly id: string;
    readonly cppSizeBytes: number;
    readonly sha256Hex: string;
  };
  readonly stages: {
    readonly guard: unknown | null;
    readonly tokens: unknown | null;
    readonly ast: unknown | null;
    readonly constraints: unknown | null;
    readonly ir: unknown | null;
    readonly validator: unknown | null;
    readonly audit: unknown | null;
    readonly test: unknown | null;
  };
  readonly telemetry: AgentTelemetryRecord[];
  readonly durationsMs: Record<string, number>;
}

/**
 * Executes the real C++ 8-stage compiler pipeline (`guard`..`test`) via `execFile`,
 * persists the run record in `compiler_runs`, saves any synthesized `.cpp` artifact
 * in private storage for step-up-gated export, and records redacted audit events.
 */
export async function compilePipelineAndSaveUserPolicy(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  rawBody: unknown,
  requestId: string,
): Promise<PipelineCompileResult> {
  requireRole(auth, ['user', 'admin']);

  const rateLimiter = deps.rateLimiter ?? postgresCompilerRateLimiter;
  const rateCheck = await rateLimiter.consume(
    `${COMPILE_RATE_LIMIT.action}:${auth.userId}`,
    auth.userId,
    COMPILE_RATE_LIMIT,
    new Date(),
  );
  if (!rateCheck.allowed) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'RATE_LIMIT_TRIGGERED',
      outcome: 'blocked',
      requestId,
      reasonCode: 'COMPILE_RATE_LIMIT_EXCEEDED',
    });
    throw new CompilerServiceError(
      429,
      'RATE_LIMITED',
      `Compilation rate limit exceeded. Wait ${rateCheck.retryAfterSeconds}s before retrying.`,
      rateCheck,
    );
  }

  const parsed = compilePipelineRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'SUSPICIOUS_INPUT_BLOCKED',
      outcome: 'blocked',
      requestId,
      reasonCode: 'SCHEMA_VALIDATION_ERROR',
    });
    throw new CompilerServiceError(
      400,
      'VALIDATION_ERROR',
      parsed.error.issues[0]?.message ?? 'Invalid pipeline compilation input.',
    );
  }

  try {
    validateNativeDslInput(parsed.data.dslSource);
  } catch (error) {
    const reasonCode =
      error instanceof NativeRunnerValidationError ? error.code : 'INVALID_DSL_INPUT';
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'SUSPICIOUS_INPUT_BLOCKED',
      outcome: 'blocked',
      requestId,
      reasonCode,
    });
    throw new CompilerServiceError(
      400,
      'VALIDATION_ERROR',
      error instanceof Error ? error.message : 'Invalid policy DSL input.',
    );
  }

  const binaryPath = deps.compilerBinPath ?? process.env.COMPILER_BIN_PATH ?? '';
  if (!binaryPath || !fs.existsSync(binaryPath)) {
    throw new CompilerServiceError(
      503,
      'COMPILER_BINARY_UNAVAILABLE',
      'Native policy compiler binary is unavailable.',
    );
  }
  const dataDir = deps.compilerDataDir ?? process.env.COMPILER_DATA_DIR;

  const currentCount = activeCompilesByUser.get(auth.userId) ?? 0;
  if (currentCount >= MAX_CONCURRENT_COMPILES_PER_USER) {
    throw new CompilerServiceError(
      429,
      'CONCURRENCY_LIMIT_EXCEEDED',
      'Too many concurrent compilations active for your account.',
    );
  }

  activeCompilesByUser.set(auth.userId, currentCount + 1);
  const runId = crypto.randomUUID();
  const createdAt = new Date();
  const pipelineStartMs = Date.now();
  const runStage = deps.runStageFn ?? runNativeStage;

  try {
    const stages: {
      guard: unknown | null;
      tokens: unknown | null;
      ast: unknown | null;
      constraints: unknown | null;
      ir: unknown | null;
      validator: unknown | null;
      audit: unknown | null;
      test: unknown | null;
    } = {
      guard: null,
      tokens: null,
      ast: null,
      constraints: null,
      ir: null,
      validator: null,
      audit: null,
      test: null,
    };

    const stageEntries: CompilerRunStageInput[] = [];
    const telemetry: AgentTelemetryRecord[] = [];
    const durationsMs: Record<string, number> = {};
    let ok = true;
    let blockedAt: NativeCompilerStage | undefined;
    let hitlRequired = false;
    let policyId: string | undefined;
    let artifact:
      | {
          readonly id: string;
          readonly cppSizeBytes: number;
          readonly sha256Hex: string;
        }
      | undefined;
    let automataMetricsSummary: unknown = null;

    const pushStageEntry = (stageName: string, payload: unknown): void => {
      if (payload === null || payload === undefined) return;
      const serialized = JSON.stringify(payload);
      stageEntries.push({
        stageName,
        payload,
        sizeBytes: Buffer.byteLength(serialized, 'utf8'),
      });
    };

    for (const stage of PIPELINE_STAGE_ORDER) {
      const res = await runStage({
        binaryPath,
        stage,
        validatedDsl: parsed.data.dslSource,
        ...(dataDir ? { dataDir } : {}),
        ...(parsed.data.approvedRepair ? { approvedRepair: parsed.data.approvedRepair } : {}),
        emitDetails: true,
      });

      durationsMs[stage] = res.durationMs;
      if (res.telemetry.length > 0) {
        telemetry.push(...res.telemetry);
      }

      const stageMeta = {
        ok: res.ok,
        decision: res.stageResult?.decision ?? null,
      };

      switch (stage) {
        case 'guard':
          stages.guard = {
            ...(typeof res.artifactJson === 'object' && res.artifactJson !== null
              ? res.artifactJson
              : {}),
            ...stageMeta,
          };
          pushStageEntry('guard', stages.guard);
          break;
        case 'lex':
          stages.tokens = {
            count: Array.isArray(res.artifactJson) ? res.artifactJson.length : 0,
            items: Array.isArray(res.artifactJson) ? res.artifactJson : [],
            ...stageMeta,
          };
          pushStageEntry('tokens', stages.tokens);
          break;
        case 'parse':
          stages.ast = {
            ...(typeof res.artifactJson === 'object' && res.artifactJson !== null
              ? res.artifactJson
              : {}),
            ...stageMeta,
            hitlRequired: res.hitlRequired,
            ...(res.hitlRequired ? { candidates: res.stageResult?.candidates ?? [] } : {}),
          };
          pushStageEntry('ast', stages.ast);
          break;
        case 'semantic':
          stages.constraints = {
            ...(typeof res.artifactJson === 'object' && res.artifactJson !== null
              ? res.artifactJson
              : {}),
            ...stageMeta,
          };
          pushStageEntry('constraints', stages.constraints);
          break;
        case 'ir': {
          let automataRef: unknown = null;
          if (res.automataJson !== null && res.automataJson !== undefined) {
            const automataSizeBytes = Buffer.byteLength(JSON.stringify(res.automataJson), 'utf8');
            const extractedMetrics =
              typeof res.automataJson === 'object'
                ? ((res.automataJson as { metrics?: unknown }).metrics ?? null)
                : null;
            automataMetricsSummary = extractedMetrics;
            pushStageEntry('automata', res.automataJson);
            automataRef = {
              available: true,
              sizeBytes: automataSizeBytes,
              fetchUrl: `/compiler/api/pipeline/runs/${runId}/stages/automata`,
              ...(extractedMetrics ? { metrics: extractedMetrics } : {}),
            };
          }
          stages.ir = {
            ...(typeof res.artifactJson === 'object' && res.artifactJson !== null
              ? res.artifactJson
              : {}),
            automata: automataRef,
            ...stageMeta,
          };
          pushStageEntry('ir', stages.ir);
          break;
        }
        case 'codegen':
          if (res.ok && res.artifactText !== null) {
            const newPolicyId = crypto.randomUUID();
            const newArtifactId = crypto.randomUUID();
            const storageRoot = resolvePrivateStorageRoot(deps.storageDir);
            const written = writePrivateValidatorArtifact({
              storageRoot,
              ownerUserId: auth.userId,
              artifactId: newArtifactId,
              generatedCpp: res.artifactText,
            });
            const summarySource = stages.constraints ?? stages.ir ?? {};
            await deps.repo.savePolicyAndArtifact({
              policyId: newPolicyId,
              artifactId: newArtifactId,
              ownerUserId: auth.userId,
              name: parsed.data.name,
              dslSource: parsed.data.dslSource,
              rulesSummaryJson: JSON.stringify(summarySource),
              storageRelPath: written.storageRelPath,
              cppSizeBytes: written.cppSizeBytes,
              sha256Hex: written.sha256Hex,
            });
            policyId = newPolicyId;
            artifact = {
              id: newArtifactId,
              cppSizeBytes: written.cppSizeBytes,
              sha256Hex: written.sha256Hex,
            };
            stages.validator = {
              artifactId: newArtifactId,
              cppSizeBytes: written.cppSizeBytes,
              sha256Hex: written.sha256Hex,
              bloomManifest: res.bloomManifestJson ?? null,
              ...stageMeta,
            };
          } else {
            stages.validator = {
              bloomManifest: res.bloomManifestJson ?? null,
              ...stageMeta,
            };
          }
          pushStageEntry('validator', stages.validator);
          break;
        case 'audit':
          stages.audit = {
            ...(typeof res.artifactJson === 'object' && res.artifactJson !== null
              ? res.artifactJson
              : {}),
            ...stageMeta,
          };
          pushStageEntry('audit', stages.audit);
          break;
        case 'test':
          stages.test = {
            ...(typeof res.artifactJson === 'object' && res.artifactJson !== null
              ? res.artifactJson
              : {}),
            ...stageMeta,
          };
          pushStageEntry('test', stages.test);
          break;
      }

      if (!res.ok) {
        ok = false;
        blockedAt = stage;
        hitlRequired = res.hitlRequired;
        break;
      }
    }

    if (telemetry.length > 0) {
      pushStageEntry('telemetry', telemetry);
    }

    durationsMs.total = Math.max(0, Date.now() - pipelineStartMs);
    const completedAt = new Date();
    const policySha256 = crypto.createHash('sha256').update(parsed.data.dslSource, 'utf8').digest('hex');

    const tokensMeta = stages.tokens as { count?: number } | null;
    const astMeta = stages.ast as { nodeCount?: number } | null;
    const auditMeta = stages.audit as { gate2_passed?: boolean } | null;
    const testMeta = stages.test as {
      tests_total?: number;
      tests_passed?: number;
      conformance_rate?: number;
    } | null;

    const metricsSummary = {
      ...(typeof tokensMeta?.count === 'number' ? { tokenCount: tokensMeta.count } : {}),
      ...(typeof astMeta?.nodeCount === 'number' ? { astNodeCount: astMeta.nodeCount } : {}),
      hitlRequired,
      ...(automataMetricsSummary ? { automataMetrics: automataMetricsSummary } : {}),
      ...(artifact ? { cppSizeBytes: artifact.cppSizeBytes } : {}),
      ...(typeof auditMeta?.gate2_passed === 'boolean' ? { gate2Passed: auditMeta.gate2_passed } : {}),
      ...(typeof testMeta?.tests_total === 'number'
        ? {
            testsTotal: testMeta.tests_total,
            testsPassed: testMeta.tests_passed ?? 0,
            conformanceRate: testMeta.conformance_rate ?? 0,
          }
        : {}),
      telemetryCount: telemetry.length,
    };

    await deps.repo.saveCompilerRun({
      runId,
      ownerUserId: auth.userId,
      policyId: policyId ?? null,
      artifactId: artifact?.id ?? null,
      policyName: parsed.data.name,
      policySha256,
      dslSource: parsed.data.dslSource,
      ok,
      blockedAt: blockedAt ?? null,
      metricsJson: JSON.stringify(metricsSummary),
      durationsJson: JSON.stringify(durationsMs),
      stageEntries,
      createdAt,
      completedAt,
    });

    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: ok
        ? 'PIPELINE_COMPILED'
        : hitlRequired
          ? 'PIPELINE_HITL_REQUIRED'
          : 'PIPELINE_COMPILE_BLOCKED',
      outcome: ok ? 'success' : 'blocked',
      resourceId: runId,
      requestId,
      reasonCode: blockedAt ? `STAGE_${blockedAt.toUpperCase()}` : 'NATIVE_PIPELINE_OK',
    });

    logCompilerSecurityEvent(ok ? 'info' : 'warn', 'compiler.pipeline.completed', {
      requestId,
      actorUserId: auth.userId,
      resourceId: runId,
      ok,
      ...(blockedAt ? { blockedAt } : {}),
    });

    return {
      runId,
      ok,
      ...(blockedAt ? { blockedAt } : {}),
      hitlRequired,
      ...(policyId ? { policyId } : {}),
      ...(artifact ? { artifact } : {}),
      stages,
      telemetry,
      durationsMs,
    };
  } finally {
    const remaining = Math.max(0, (activeCompilesByUser.get(auth.userId) ?? 1) - 1);
    if (remaining === 0) {
      activeCompilesByUser.delete(auth.userId);
    } else {
      activeCompilesByUser.set(auth.userId, remaining);
    }
  }
}

export const ALLOWED_PIPELINE_STAGE_NAMES = new Set<string>([
  'guard',
  'tokens',
  'ast',
  'constraints',
  'ir',
  'automata',
  'validator',
  'audit',
  'test',
  'telemetry',
  'attacks',
  'test_suite',
]);

export interface PipelineRunSummaryDto {
  readonly runId: string;
  readonly policyId: string | null;
  readonly artifactId: string | null;
  readonly policyName: string;
  readonly policySha256: string;
  readonly ok: boolean;
  readonly blockedAt: string | null;
  readonly hitlRequired: boolean;
  readonly metrics: Record<string, unknown>;
  readonly durationsMs: Record<string, number>;
  readonly createdAt: string;
  readonly completedAt: string;
}

function safeParseJsonObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw || '{}') as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function mapRunToSummaryDto(row: SavedCompilerRunRecord): PipelineRunSummaryDto {
  const metrics = safeParseJsonObject(row.metricsJson);
  const durationsRaw = safeParseJsonObject(row.durationsJson);
  const durationsMs: Record<string, number> = {};
  for (const [k, v] of Object.entries(durationsRaw)) {
    if (typeof v === 'number') {
      durationsMs[k] = v;
    }
  }
  return {
    runId: row.id,
    policyId: row.policyId,
    artifactId: row.artifactId,
    policyName: row.policyName,
    policySha256: row.policySha256,
    ok: row.ok,
    blockedAt: row.blockedAt,
    hitlRequired: Boolean(metrics.hitlRequired),
    metrics,
    durationsMs,
    createdAt: row.createdAt,
    completedAt: row.completedAt,
  };
}

function encodeRunCursor(createdAtIso: string, id: string): string {
  return Buffer.from(`${createdAtIso}|${id}`, 'utf8').toString('base64url');
}

function decodeRunCursor(rawCursor: string): { createdAt: Date; id: string } {
  try {
    const decoded = Buffer.from(rawCursor, 'base64url').toString('utf8');
    const sep = decoded.indexOf('|');
    if (sep <= 0) {
      throw new Error('Missing separator');
    }
    const iso = decoded.slice(0, sep);
    const id = decoded.slice(sep + 1);
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()) || !UUID_REGEX.test(id)) {
      throw new Error('Invalid cursor components');
    }
    return { createdAt: d, id };
  } catch {
    throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'Invalid pagination cursor.');
  }
}

export async function listUserPipelineRuns(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  query: { limitRaw?: string | null; cursorRaw?: string | null },
): Promise<{ runs: PipelineRunSummaryDto[]; nextCursor: string | null }> {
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
      ? decodeRunCursor(query.cursorRaw.trim())
      : null;

  const { runs, hasMore } = await deps.repo.listCompilerRunsForOwner(auth.userId, {
    limit,
    cursor,
  });

  const mapped = runs.map(mapRunToSummaryDto);
  const last = mapped[mapped.length - 1];
  const nextCursor = hasMore && last ? encodeRunCursor(last.createdAt, last.runId) : null;

  return { runs: mapped, nextCursor };
}

export async function getUserPipelineRunDetail(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  runId: string,
): Promise<{
  run: PipelineRunSummaryDto & { readonly dslSource: string | null };
  stages: CompilerRunStageIndexItem[];
}> {
  requireRole(auth, ['user', 'admin']);
  if (!UUID_REGEX.test(runId)) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }
  const found = await deps.repo.findCompilerRunForOwner(runId, auth.userId);
  if (!found) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }
  return {
    run: {
      ...mapRunToSummaryDto(found.run),
      dslSource: found.run.dslSource,
    },
    stages: found.stages,
  };
}

export async function getUserPipelineRunStage(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  runId: string,
  stageName: string,
): Promise<{
  runId: string;
  stageName: string;
  sizeBytes: number;
  createdAt: string;
  payload: unknown;
}> {
  requireRole(auth, ['user', 'admin']);
  if (!ALLOWED_PIPELINE_STAGE_NAMES.has(stageName)) {
    throw new CompilerServiceError(400, 'INVALID_STAGE', `Unsupported pipeline stage "${stageName}".`);
  }
  if (!UUID_REGEX.test(runId)) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }
  const result = await deps.repo.findCompilerRunStageForOwner(runId, auth.userId, stageName);
  if (result.status === 'run_not_found') {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }
  if (result.status === 'stage_not_found') {
    throw new CompilerServiceError(404, 'STAGE_NOT_FOUND', 'Stage output not found for this run.');
  }
  return result.stage;
}

export async function deleteUserPipelineRun(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  runId: string,
  requestId: string,
): Promise<{
  ok: true;
  deletedRunId: string;
  deletedArtifactId: string | null;
  deletedPolicyId: string | null;
}> {
  requireRole(auth, ['user', 'admin']);
  if (!UUID_REGEX.test(runId)) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }

  const deleted = await deps.repo.deleteCompilerRunForOwner(runId, auth.userId);
  if (!deleted) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }

  if (deleted.canDeleteArtifact && deleted.storageRelPath) {
    try {
      const storageRoot = resolvePrivateStorageRoot(deps.storageDir);
      const fullPath = resolveContainmentPath(storageRoot, deleted.storageRelPath);
      if (fs.existsSync(/*turbopackIgnore: true*/ fullPath)) {
        fs.rmSync(fullPath, { force: true });
      }
    } catch {
      // Do not fail delete response if file was already purged by retention cleanup.
    }
  }

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'PIPELINE_RUN_DELETED',
    outcome: 'success',
    resourceId: deleted.runId,
    requestId,
    reasonCode: deleted.canDeleteArtifact && deleted.artifactId ? 'WITH_ARTIFACT' : 'RUN_ONLY',
  });
  logCompilerSecurityEvent('info', 'compiler.pipeline.run_deleted', {
    requestId,
    actorUserId: auth.userId,
    resourceId: deleted.runId,
  });

  return {
    ok: true,
    deletedRunId: deleted.runId,
    deletedArtifactId: deleted.canDeleteArtifact ? deleted.artifactId : null,
    deletedPolicyId: deleted.canDeletePolicy ? deleted.policyId : null,
  };
}

async function consumeServiceRateLimit(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  policy: CompilerRateLimitPolicy,
  requestId: string,
  reasonCode: string,
): Promise<void> {
  const rateLimiter = deps.rateLimiter ?? postgresCompilerRateLimiter;
  const rateCheck = await rateLimiter.consume(
    `${policy.action}:${auth.userId}`,
    auth.userId,
    policy,
    new Date(),
  );
  if (!rateCheck.allowed) {
    await deps.repo.recordAuditEvent({
      actorUserId: auth.userId,
      eventType: 'RATE_LIMIT_TRIGGERED',
      outcome: 'blocked',
      requestId,
      reasonCode,
    });
    throw new CompilerServiceError(
      429,
      'RATE_LIMITED',
      `Rate limit exceeded. Wait ${rateCheck.retryAfterSeconds}s before retrying.`,
      rateCheck,
    );
  }
}

function resolveNativeBinaryConfig(deps: CompilerServiceDeps): {
  binaryPath: string;
  dataDir: string | undefined;
} {
  const binaryPath = deps.compilerBinPath ?? process.env.COMPILER_BIN_PATH ?? '';
  if (!binaryPath || !fs.existsSync(/*turbopackIgnore: true*/ binaryPath)) {
    throw new CompilerServiceError(
      503,
      'COMPILER_BINARY_UNAVAILABLE',
      'Native policy compiler binary is unavailable.',
    );
  }
  const dataDir = deps.compilerDataDir ?? process.env.COMPILER_DATA_DIR;
  return { binaryPath, dataDir };
}

async function withUserNativeConcurrency<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  const currentCount = activeCompilesByUser.get(userId) ?? 0;
  if (currentCount >= MAX_CONCURRENT_COMPILES_PER_USER) {
    throw new CompilerServiceError(
      429,
      'CONCURRENCY_LIMIT_EXCEEDED',
      'Too many concurrent native operations active for your account.',
    );
  }
  activeCompilesByUser.set(userId, currentCount + 1);
  try {
    return await fn();
  } finally {
    const remaining = Math.max(0, (activeCompilesByUser.get(userId) ?? 1) - 1);
    if (remaining === 0) {
      activeCompilesByUser.delete(userId);
    } else {
      activeCompilesByUser.set(userId, remaining);
    }
  }
}

async function requireOwnedRunWithDsl(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  runId: string,
  requireCompilable: boolean,
): Promise<{
  run: SavedCompilerRunRecord;
  dslSource: string;
}> {
  if (!UUID_REGEX.test(runId)) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }
  const found = await deps.repo.findCompilerRunForOwner(runId, auth.userId);
  if (!found) {
    throw new CompilerServiceError(404, 'RUN_NOT_FOUND', 'Pipeline run not found.');
  }
  if (!found.run.dslSource) {
    throw new CompilerServiceError(
      400,
      'DSL_SOURCE_UNAVAILABLE',
      'Pipeline run does not have stored DSL source.',
    );
  }
  if (requireCompilable && !found.run.ok) {
    throw new CompilerServiceError(
      400,
      'POLICY_NOT_COMPILABLE',
      'Run must pass compilation before running password or test-suite evaluation.',
    );
  }
  return { run: found.run, dslSource: found.run.dslSource };
}

const evaluatePasswordRequestSchema = z.object({
  runId: z.string().trim().min(1),
  password: z.string(),
  approvedRepair: z.enum(['A', 'B']).optional(),
});

const runIdOnlyRequestSchema = z.object({
  runId: z.string().trim().min(1),
  approvedRepair: z.enum(['A', 'B']).optional(),
});

export async function evaluatePipelinePasswordForUserRun(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  rawBody: unknown,
  requestId: string,
): Promise<Record<string, unknown>> {
  requireRole(auth, ['user', 'admin']);
  await consumeServiceRateLimit(
    deps,
    auth,
    PASSWORD_EVALUATE_RATE_LIMIT,
    requestId,
    'EVALUATE_RATE_LIMIT_EXCEEDED',
  );

  const parsed = evaluatePasswordRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'Valid runId and password are required.');
  }

  try {
    validateCandidatePassword(parsed.data.password);
  } catch (error) {
    throw new CompilerServiceError(
      400,
      'VALIDATION_ERROR',
      error instanceof Error ? error.message : 'Invalid candidate password input.',
    );
  }

  const { run, dslSource } = await requireOwnedRunWithDsl(deps, auth, parsed.data.runId, true);
  const { binaryPath, dataDir } = resolveNativeBinaryConfig(deps);
  const runEvaluate = deps.runEvaluateFn ?? runNativeEvaluatePassword;

  const nativeRes = await withUserNativeConcurrency(auth.userId, () =>
    runEvaluate({
      binaryPath,
      validatedDsl: dslSource,
      password: parsed.data.password,
      ...(dataDir ? { dataDir } : {}),
      ...(parsed.data.approvedRepair ? { approvedRepair: parsed.data.approvedRepair } : {}),
    }),
  );

  if (!nativeRes.ok || !nativeRes.evaluateReport) {
    throw new CompilerServiceError(
      400,
      nativeRes.hitlRequired ? 'POLICY_HITL_REQUIRED' : 'EVALUATION_FAILED',
      'Policy evaluation could not be completed against the selected run.',
    );
  }

  const report = nativeRes.evaluateReport;
  const verdict = typeof report.verdict === 'string' ? report.verdict : 'REJECT';
  const accepted = Boolean(report.accepted);

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'PASSWORD_EVALUATED',
    outcome: accepted ? 'success' : 'blocked',
    resourceId: run.id,
    requestId,
    reasonCode: `VERDICT_${verdict}`,
  });
  logCompilerSecurityEvent('info', 'compiler.pipeline.password_evaluated', {
    requestId,
    actorUserId: auth.userId,
    resourceId: run.id,
    verdict,
  });

  return {
    runId: run.id,
    policyName: run.policyName,
    ...report,
    telemetry: nativeRes.telemetry,
    durationsMs: {
      evaluate: nativeRes.durationMs,
      ...(typeof report.evaluationDurationMs === 'number'
        ? { engineInternalMs: report.evaluationDurationMs }
        : {}),
    },
  };
}

export async function simulateAttacksForUserRun(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  rawBody: unknown,
  requestId: string,
): Promise<Record<string, unknown>> {
  requireRole(auth, ['user', 'admin']);
  await consumeServiceRateLimit(
    deps,
    auth,
    COMPILE_RATE_LIMIT,
    requestId,
    'ATTACK_SIM_RATE_LIMIT_EXCEEDED',
  );

  const parsed = runIdOnlyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'runId is required.');
  }

  const { run, dslSource } = await requireOwnedRunWithDsl(deps, auth, parsed.data.runId, false);
  const { binaryPath, dataDir } = resolveNativeBinaryConfig(deps);
  const runAttacks = deps.runAttacksFn ?? runNativeSimulateAttacks;

  const nativeRes = await withUserNativeConcurrency(auth.userId, () =>
    runAttacks({
      binaryPath,
      validatedDsl: dslSource,
      ...(dataDir ? { dataDir } : {}),
    }),
  );

  if (!nativeRes.ok || !nativeRes.attacksReport) {
    throw new CompilerServiceError(500, 'ATTACK_SIMULATION_FAILED', 'Attack simulation failed.');
  }

  const stagePayload = {
    ...nativeRes.attacksReport,
    telemetry: nativeRes.telemetry,
    durationMs: nativeRes.durationMs,
  };
  await deps.repo.saveCompilerRunStageForOwner(run.id, auth.userId, {
    stageName: 'attacks',
    payload: stagePayload,
    sizeBytes: Buffer.byteLength(JSON.stringify(stagePayload), 'utf8'),
  });

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'ATTACK_SIMULATION_EXECUTED',
    outcome: 'success',
    resourceId: run.id,
    requestId,
    reasonCode: 'SIMULATE_ATTACKS_COMPLETE',
  });
  logCompilerSecurityEvent('info', 'compiler.pipeline.attacks_simulated', {
    requestId,
    actorUserId: auth.userId,
    resourceId: run.id,
    durationMs: nativeRes.durationMs,
  });

  return {
    runId: run.id,
    stageName: 'attacks',
    fetchUrl: `/compiler/api/pipeline/runs/${run.id}/stages/attacks`,
    ...stagePayload,
  };
}

export async function runTestSuiteForUserRun(
  deps: CompilerServiceDeps,
  auth: AuthorizationContext,
  rawBody: unknown,
  requestId: string,
): Promise<Record<string, unknown>> {
  requireRole(auth, ['user', 'admin']);
  await consumeServiceRateLimit(
    deps,
    auth,
    COMPILE_RATE_LIMIT,
    requestId,
    'TEST_SUITE_RATE_LIMIT_EXCEEDED',
  );

  const parsed = runIdOnlyRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new CompilerServiceError(400, 'VALIDATION_ERROR', 'runId is required.');
  }

  const { run, dslSource } = await requireOwnedRunWithDsl(deps, auth, parsed.data.runId, true);
  const { binaryPath, dataDir } = resolveNativeBinaryConfig(deps);
  const runBatch = deps.runTestSuiteFn ?? runNativeTestSuiteBatch;
  const preparedCases = getPreparedTestSuiteCases();

  const nativeRes = await withUserNativeConcurrency(auth.userId, () =>
    runBatch({
      binaryPath,
      validatedDsl: dslSource,
      cases: preparedCases.map((c) => ({ id: c.id, candidateBuffer: c.candidateBuffer })),
      ...(dataDir ? { dataDir } : {}),
      ...(parsed.data.approvedRepair ? { approvedRepair: parsed.data.approvedRepair } : {}),
    }),
  );

  if (!nativeRes.ok || !nativeRes.report) {
    throw new CompilerServiceError(
      400,
      nativeRes.hitlRequired ? 'POLICY_HITL_REQUIRED' : 'TEST_SUITE_FAILED',
      'Test suite execution failed for this policy run.',
    );
  }

  const byId = new Map(nativeRes.report.results.map((r) => [r.id, r]));
  const cases = preparedCases.map((tc) => {
    const actualRow = byId.get(tc.id);
    const actualVerdict: 'ACCEPT' | 'REJECT' = actualRow?.verdict ?? 'REJECT';
    const matched = tc.expectedOutcome === actualVerdict;
    const actualSummary =
      actualRow && actualRow.reasons.length > 0
        ? `${actualVerdict}: ${actualRow.reasons.join('; ')}`
        : `${actualVerdict}: Satisfies compiled policy rules and blocklist checks`;
    return {
      id: tc.id,
      category: tc.category,
      description: tc.description,
      expected: tc.expected,
      expectedOutcome: tc.expectedOutcome,
      actualVerdict,
      actual: actualSummary,
      reasons: actualRow?.reasons ?? [],
      matched,
      durationMs: actualRow?.durationMs ?? 0,
    };
  });

  const mismatches = cases.filter((c) => !c.matched);
  const matchedCount = cases.length - mismatches.length;
  const passRate =
    cases.length > 0 ? Number(((matchedCount / cases.length) * 100).toFixed(2)) : 0;

  const stagePayload = {
    totalCases: cases.length,
    matchedCount,
    mismatchCount: mismatches.length,
    passRate,
    acceptedCount: nativeRes.report.acceptedCount,
    rejectedCount: nativeRes.report.rejectedCount,
    durationMs: nativeRes.durationMs,
    mismatches,
    cases,
    telemetry: nativeRes.telemetry,
  };

  await deps.repo.saveCompilerRunStageForOwner(run.id, auth.userId, {
    stageName: 'test_suite',
    payload: stagePayload,
    sizeBytes: Buffer.byteLength(JSON.stringify(stagePayload), 'utf8'),
  });

  await deps.repo.recordAuditEvent({
    actorUserId: auth.userId,
    eventType: 'TEST_SUITE_EXECUTED',
    outcome: 'success',
    resourceId: run.id,
    requestId,
    reasonCode: `MATCHED_${matchedCount}_OF_${cases.length}`,
  });
  logCompilerSecurityEvent('info', 'compiler.pipeline.test_suite_executed', {
    requestId,
    actorUserId: auth.userId,
    resourceId: run.id,
    matchedCount,
    totalCases: cases.length,
    durationMs: nativeRes.durationMs,
  });

  return {
    runId: run.id,
    stageName: 'test_suite',
    fetchUrl: `/compiler/api/pipeline/runs/${run.id}/stages/test_suite`,
    ...stagePayload,
  };
}
