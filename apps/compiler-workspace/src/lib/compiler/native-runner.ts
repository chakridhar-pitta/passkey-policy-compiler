import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export { DISABLED_SANDBOX_ACTIONS } from './disabled-actions.ts';

export type NativeCompilerStage =
  | 'guard'
  | 'lex'
  | 'parse'
  | 'semantic'
  | 'ir'
  | 'codegen'
  | 'audit'
  | 'test';

const ALLOWLISTED_STAGES = new Set<string>([
  'guard',
  'lex',
  'parse',
  'semantic',
  'ir',
  'codegen',
  'audit',
  'test',
]);
const ALLOWLISTED_BINARY_NAMES = new Set(['policy_compiler', 'policy_compiler.exe']);
export const MAX_NATIVE_DSL_BYTES = 32 * 1024;
export const MAX_CANDIDATE_PASSWORD_CHARS = 128;
export const EXECUTION_TIMEOUT_MS = 10_000;
export const MAX_OUTPUT_BYTES = 1024 * 1024;
const MAX_GLOBAL_CONCURRENCY = 4;
const ASCII_PRINTABLE_OR_WS_REGEX = /^[\x09\x0a\x0d\x20-\x7e]+$/;
const PASSWORD_ASCII_PRINTABLE_REGEX = /^[\x20-\x7e]{1,128}$/;

let activeSubprocesses = 0;

export class NativeRunnerValidationError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'NativeRunnerValidationError';
    this.code = code;
  }
}

export interface AgentTelemetryRecord {
  readonly agentId: string;
  readonly stage: string;
  readonly inputSummary: string;
  readonly observation: string;
  readonly decision: string;
  readonly actionTaken: string;
  readonly evidence: string;
  readonly confidence: number;
  readonly resultStatus: string;
  readonly timestamp: string;
}

export interface StageResultEnvelope {
  readonly stage: string;
  readonly ok: boolean;
  readonly decision: string;
  readonly artifact_file: string;
  readonly candidates?: readonly {
    readonly id: string;
    readonly candidateText: string;
    readonly rationale: string;
    readonly confidence: number;
  }[];
}

export interface NativeStageExecutionResult {
  readonly stage: NativeCompilerStage;
  readonly exitCode: number;
  readonly ok: boolean;
  readonly hitlRequired: boolean;
  readonly durationMs: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly stageResult: StageResultEnvelope | null;
  readonly artifactJson: unknown | null;
  readonly artifactText: string | null;
  readonly automataJson: unknown | null;
  readonly bloomManifestJson: unknown | null;
  readonly telemetry: AgentTelemetryRecord[];
}

export function validateNativeDslInput(dslSource: string, maxBytes = MAX_NATIVE_DSL_BYTES): string {
  if (typeof dslSource !== 'string' || dslSource.trim().length === 0) {
    throw new NativeRunnerValidationError('EMPTY_DSL', 'Policy DSL input is required.');
  }
  const bytes = Buffer.byteLength(dslSource, 'utf8');
  if (bytes > maxBytes) {
    throw new NativeRunnerValidationError(
      'DSL_TOO_LARGE',
      `Policy DSL exceeds maximum ${maxBytes} byte limit.`,
    );
  }
  if (!ASCII_PRINTABLE_OR_WS_REGEX.test(dslSource)) {
    throw new NativeRunnerValidationError(
      'NON_ASCII_DSL',
      'Policy DSL permits printable ASCII characters and standard whitespace only.',
    );
  }
  return dslSource;
}

export function validateCandidatePassword(password: string): string {
  if (typeof password !== 'string' || password.length === 0) {
    throw new NativeRunnerValidationError('EMPTY_PASSWORD', 'Candidate password is required.');
  }
  if (password.length > MAX_CANDIDATE_PASSWORD_CHARS) {
    throw new NativeRunnerValidationError(
      'PASSWORD_TOO_LONG',
      `Candidate password must not exceed ${MAX_CANDIDATE_PASSWORD_CHARS} ASCII characters.`,
    );
  }
  if (!PASSWORD_ASCII_PRINTABLE_REGEX.test(password)) {
    throw new NativeRunnerValidationError(
      'NON_ASCII_PASSWORD',
      'Candidate password permits printable ASCII characters only (no control characters).',
    );
  }
  return password;
}

function readJsonIfExists(filePath: string): unknown | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw) as unknown;
}

function readTextIfExists(filePath: string): string | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  return fs.readFileSync(filePath, 'utf8');
}

function assertBinaryAllowed(binaryPath: string): void {
  if (!path.isAbsolute(binaryPath)) {
    throw new Error('Compiler executable path must be absolute.');
  }
  const exeName = path.basename(binaryPath).toLowerCase();
  if (!ALLOWLISTED_BINARY_NAMES.has(exeName)) {
    throw new Error('Executable name is not in compiler binary allowlist.');
  }
}

async function execNativeProcess(opts: {
  binaryPath: string;
  args: string[];
  workDir: string;
  dataDir?: string;
  stdinText?: string;
  label: string;
  redactStderr?: boolean;
}): Promise<{ stdout: string; stderr: string; exitCode: number; durationMs: number }> {
  assertBinaryAllowed(opts.binaryPath);

  if (activeSubprocesses >= MAX_GLOBAL_CONCURRENCY) {
    throw new Error('Compiler worker concurrency limit reached. Try again momentarily.');
  }

  activeSubprocesses += 1;
  const startMs = Date.now();
  const childEnv: NodeJS.ProcessEnv = {
    // On Windows MinGW builds, DLL resolution for libstdc++/libgcc relies on PATH.
    PATH: process.platform === 'win32' ? (process.env.PATH ?? '') : '',
    NODE_ENV: process.env.NODE_ENV,
  };
  if (opts.dataDir) {
    childEnv.COMPILER_DATA_DIR = opts.dataDir;
  }

  try {
    return await new Promise((resolve, reject) => {
      const child = execFile(
        opts.binaryPath,
        opts.args,
        {
          cwd: opts.workDir,
          shell: false,
          timeout: EXECUTION_TIMEOUT_MS,
          maxBuffer: MAX_OUTPUT_BYTES,
          windowsHide: true,
          env: childEnv,
        },
        (error, stdoutRaw, stderrRaw) => {
          const durationMs = Math.max(0, Date.now() - startMs);
          const stdout = opts.redactStderr
            ? ''
            : String(stdoutRaw ?? '').slice(0, MAX_OUTPUT_BYTES);
          const stderr = opts.redactStderr
            ? ''
            : String(stderrRaw ?? '').slice(0, MAX_OUTPUT_BYTES);

          if (!error) {
            resolve({ stdout, stderr, exitCode: 0, durationMs });
            return;
          }
          const execErr = error as NodeJS.ErrnoException & {
            code?: number | string;
            killed?: boolean;
            signal?: string | null;
          };
          if (execErr.killed || execErr.signal) {
            reject(new Error(`Compiler operation "${opts.label}" timed out or was terminated.`));
            return;
          }
          if (typeof execErr.code !== 'number') {
            reject(
              new Error(
                `Compiler operation "${opts.label}" failed to launch.`,
              ),
            );
            return;
          }
          resolve({ stdout, stderr, exitCode: execErr.code, durationMs });
        },
      );

      if (opts.stdinText !== undefined && child.stdin) {
        child.stdin.on('error', () => {
          // Ignore EPIPE if process exits before reading stdin.
        });
        child.stdin.end(opts.stdinText, 'utf8');
      }
    });
  } finally {
    activeSubprocesses = Math.max(0, activeSubprocesses - 1);
  }
}

/**
 * Fixed-path, non-shell execution helper for allowlisted stage invocations.
 * Never constructs shell commands from user input and bounds CPU time, output size, concurrency, and FS access.
 */
export async function runNativeStage(opts: {
  binaryPath: string;
  stage: NativeCompilerStage;
  validatedDsl: string;
  dataDir?: string;
  approvedRepair?: 'A' | 'B';
  emitDetails?: boolean;
  maxInputBytes?: number;
}): Promise<NativeStageExecutionResult> {
  assertBinaryAllowed(opts.binaryPath);
  if (!ALLOWLISTED_STAGES.has(opts.stage)) {
    throw new Error('Requested compiler stage is not allowlisted.');
  }

  const dsl = validateNativeDslInput(opts.validatedDsl, opts.maxInputBytes ?? MAX_NATIVE_DSL_BYTES);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-stage-'));
  const policyFile = path.join(workDir, 'policy.dsl');
  const outDir = path.join(workDir, 'out');

  try {
    fs.mkdirSync(outDir, { mode: 0o700 });
    fs.writeFileSync(policyFile, dsl, { encoding: 'utf8', mode: 0o600 });

    const args = ['--stage', opts.stage, '--policy', policyFile, '--out-dir', outDir];
    if (opts.emitDetails !== false) {
      args.push('--emit-details');
    }
    if (opts.approvedRepair === 'A' || opts.approvedRepair === 'B') {
      args.push('--approve-repair', opts.approvedRepair);
    }

    const { stdout, stderr, exitCode, durationMs } = await execNativeProcess({
      binaryPath: opts.binaryPath,
      args,
      workDir,
      ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
      label: opts.stage,
    });

    const stageResult = readJsonIfExists(
      path.join(outDir, 'stage_result.json'),
    ) as StageResultEnvelope | null;

    if (!stageResult) {
      throw new Error(
        `Compiler stage "${opts.stage}" exited (${exitCode}) without stage_result.json.`,
      );
    }

    const hitlRequired = exitCode === 20 || stageResult.decision === 'NEEDS_HUMAN';
    const artifactRel = stageResult.artifact_file;
    let artifactJson: unknown | null = null;
    let artifactText: string | null = null;
    if (artifactRel) {
      const artifactPath = path.join(outDir, path.basename(artifactRel));
      if (artifactRel.endsWith('.json')) {
        artifactJson = readJsonIfExists(artifactPath);
      } else {
        artifactText = readTextIfExists(artifactPath);
      }
    }

    const automataJson =
      opts.stage === 'ir' ? readJsonIfExists(path.join(outDir, 'automata.json')) : null;
    const bloomManifestJson =
      opts.stage === 'codegen'
        ? readJsonIfExists(path.join(outDir, 'generated_bloom_manifest.json'))
        : null;
    const telemetryRaw = readJsonIfExists(path.join(outDir, 'telemetry.json'));
    const telemetry = Array.isArray(telemetryRaw) ? (telemetryRaw as AgentTelemetryRecord[]) : [];

    return {
      stage: opts.stage,
      exitCode,
      ok: Boolean(stageResult.ok) && exitCode === 0,
      hitlRequired,
      durationMs,
      stdout,
      stderr,
      stageResult,
      artifactJson,
      artifactText,
      automataJson,
      bloomManifestJson,
      telemetry,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export interface NativeEvaluateResult {
  readonly exitCode: number;
  readonly ok: boolean;
  readonly hitlRequired: boolean;
  readonly durationMs: number;
  readonly evaluateReport: Record<string, unknown> | null;
  readonly telemetry: AgentTelemetryRecord[];
}

export async function runNativeEvaluatePassword(opts: {
  binaryPath: string;
  validatedDsl: string;
  password: string;
  dataDir?: string;
  approvedRepair?: 'A' | 'B';
}): Promise<NativeEvaluateResult> {
  assertBinaryAllowed(opts.binaryPath);
  const dsl = validateNativeDslInput(opts.validatedDsl);
  const validPwd = validateCandidatePassword(opts.password);

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-eval-'));
  const policyFile = path.join(workDir, 'policy.dsl');
  const outDir = path.join(workDir, 'out');

  try {
    fs.mkdirSync(outDir, { mode: 0o700 });
    fs.writeFileSync(policyFile, dsl, { encoding: 'utf8', mode: 0o600 });

    const args = [
      '--stage',
      'evaluate',
      '--policy',
      policyFile,
      '--out-dir',
      outDir,
      '--password-stdin',
      '--emit-details',
    ];
    if (opts.approvedRepair === 'A' || opts.approvedRepair === 'B') {
      args.push('--approve-repair', opts.approvedRepair);
    }

    const { exitCode, durationMs } = await execNativeProcess({
      binaryPath: opts.binaryPath,
      args,
      workDir,
      ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
      stdinText: `${validPwd}\n`,
      label: 'evaluate',
      redactStderr: true,
    });

    const stageResult = readJsonIfExists(
      path.join(outDir, 'stage_result.json'),
    ) as StageResultEnvelope | null;
    if (!stageResult) {
      throw new Error(`Password evaluation exited (${exitCode}) without stage_result.json.`);
    }

    const evaluateReport = readJsonIfExists(
      path.join(outDir, 'evaluate_report.json'),
    ) as Record<string, unknown> | null;
    const telemetryRaw = readJsonIfExists(path.join(outDir, 'telemetry.json'));
    const telemetry = Array.isArray(telemetryRaw) ? (telemetryRaw as AgentTelemetryRecord[]) : [];

    return {
      exitCode,
      ok: Boolean(stageResult.ok) && exitCode === 0,
      hitlRequired: exitCode === 20 || stageResult.decision === 'NEEDS_HUMAN',
      durationMs,
      evaluateReport,
      telemetry,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export interface NativeAttackSimulationResult {
  readonly exitCode: number;
  readonly ok: boolean;
  readonly durationMs: number;
  readonly attacksReport: Record<string, unknown> | null;
  readonly telemetry: AgentTelemetryRecord[];
}

export async function runNativeSimulateAttacks(opts: {
  binaryPath: string;
  validatedDsl?: string;
  dataDir?: string;
}): Promise<NativeAttackSimulationResult> {
  assertBinaryAllowed(opts.binaryPath);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-attacks-'));
  const outDir = path.join(workDir, 'out');

  try {
    fs.mkdirSync(outDir, { mode: 0o700 });
    const args = ['--simulate-attacks', '--out-dir', outDir, '--emit-details'];
    if (opts.validatedDsl) {
      const dsl = validateNativeDslInput(opts.validatedDsl);
      const policyFile = path.join(workDir, 'policy.dsl');
      fs.writeFileSync(policyFile, dsl, { encoding: 'utf8', mode: 0o600 });
      args.push('--policy', policyFile);
    }

    const { exitCode, durationMs } = await execNativeProcess({
      binaryPath: opts.binaryPath,
      args,
      workDir,
      ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
      label: 'simulate-attacks',
    });

    const attacksReport = readJsonIfExists(
      path.join(outDir, 'attacks_report.json'),
    ) as Record<string, unknown> | null;
    if (!attacksReport) {
      throw new Error(`Attack simulation exited (${exitCode}) without attacks_report.json.`);
    }
    const telemetryRaw = readJsonIfExists(path.join(outDir, 'telemetry.json'));
    const telemetry = Array.isArray(telemetryRaw) ? (telemetryRaw as AgentTelemetryRecord[]) : [];

    return {
      exitCode,
      ok: exitCode === 0,
      durationMs,
      attacksReport,
      telemetry,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export interface NativeTestSuiteBatchResult {
  readonly exitCode: number;
  readonly ok: boolean;
  readonly hitlRequired: boolean;
  readonly durationMs: number;
  readonly report: {
    readonly results: ReadonlyArray<{
      readonly id: string;
      readonly verdict: 'ACCEPT' | 'REJECT';
      readonly accepted: boolean;
      readonly durationMs: number;
      readonly reasons: readonly string[];
    }>;
    readonly totalEvaluated: number;
    readonly acceptedCount: number;
    readonly rejectedCount: number;
  } | null;
  readonly telemetry: AgentTelemetryRecord[];
}

export async function runNativeTestSuiteBatch(opts: {
  binaryPath: string;
  validatedDsl: string;
  cases: ReadonlyArray<{ readonly id: string; readonly candidateBuffer: Buffer }>;
  dataDir?: string;
  approvedRepair?: 'A' | 'B';
}): Promise<NativeTestSuiteBatchResult> {
  assertBinaryAllowed(opts.binaryPath);
  const dsl = validateNativeDslInput(opts.validatedDsl);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'compiler-batch-'));
  const policyFile = path.join(workDir, 'policy.dsl');
  const batchFile = path.join(workDir, 'batch.tsv');
  const outDir = path.join(workDir, 'out');

  try {
    fs.mkdirSync(outDir, { mode: 0o700 });
    fs.writeFileSync(policyFile, dsl, { encoding: 'utf8', mode: 0o600 });
    const batchLines = opts.cases.map(
      (c) => `${c.id.replace(/[\r\n\t]/g, '')}\t${c.candidateBuffer.toString('hex')}`,
    );
    fs.writeFileSync(batchFile, `${batchLines.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });

    const args = [
      '--stage',
      'test-suite',
      '--policy',
      policyFile,
      '--batch-file',
      batchFile,
      '--out-dir',
      outDir,
      '--emit-details',
    ];
    if (opts.approvedRepair === 'A' || opts.approvedRepair === 'B') {
      args.push('--approve-repair', opts.approvedRepair);
    }

    const { exitCode, durationMs } = await execNativeProcess({
      binaryPath: opts.binaryPath,
      args,
      workDir,
      ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
      label: 'test-suite',
    });

    const stageResult = readJsonIfExists(
      path.join(outDir, 'stage_result.json'),
    ) as StageResultEnvelope | null;
    if (!stageResult) {
      throw new Error(`Test suite batch exited (${exitCode}) without stage_result.json.`);
    }

    const report = readJsonIfExists(
      path.join(outDir, 'test_suite_report.json'),
    ) as NativeTestSuiteBatchResult['report'];
    const telemetryRaw = readJsonIfExists(path.join(outDir, 'telemetry.json'));
    const telemetry = Array.isArray(telemetryRaw) ? (telemetryRaw as AgentTelemetryRecord[]) : [];

    return {
      exitCode,
      ok: Boolean(stageResult.ok) && exitCode === 0,
      hitlRequired: exitCode === 20 || stageResult.decision === 'NEEDS_HUMAN',
      durationMs,
      report,
      telemetry,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export async function runFixedStageBinary(opts: {
  binaryPath: string;
  stage: NativeCompilerStage;
  validatedDsl: string;
  dataDir?: string;
  approvedRepair?: 'A' | 'B';
}): Promise<NativeStageExecutionResult> {
  return runNativeStage(opts);
}
