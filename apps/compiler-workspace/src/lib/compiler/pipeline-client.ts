export type StudioTabId = 'compiler' | 'password-test' | 'logs' | 'benchmark' | 'attack-sim';

export type LogsSubTabId =
  | 'telemetry-diagnostics'
  | 'tokens'
  | 'ast-ir'
  | 'automata'
  | 'generated-code'
  | 'security-analysis'
  | 'blocklist-bloom'
  | 'test-results';

export type PipelineStageName =
  | 'guard'
  | 'tokens'
  | 'ast'
  | 'constraints'
  | 'ir'
  | 'automata'
  | 'validator'
  | 'audit'
  | 'test'
  | 'telemetry'
  | 'attacks'
  | 'test_suite';

export interface StudioTabDef {
  readonly id: StudioTabId;
  readonly label: string;
  readonly active: boolean;
}

export interface LogsSubTabDef {
  readonly id: LogsSubTabId;
  readonly label: string;
  readonly active: boolean;
}

export const WORKSPACE_TABS: readonly StudioTabDef[] = [
  { id: 'compiler', label: 'Compiler', active: true },
  { id: 'password-test', label: 'Password Test', active: true },
  { id: 'logs', label: 'Logs', active: true },
  { id: 'benchmark', label: 'Benchmark', active: true },
  { id: 'attack-sim', label: 'Attack Simulator', active: true },
];

export const LOGS_SUB_TABS: readonly LogsSubTabDef[] = [
  { id: 'telemetry-diagnostics', label: 'Telemetry/Diagnostics', active: true },
  { id: 'tokens', label: 'Tokens', active: true },
  { id: 'ast-ir', label: 'AST & IR', active: true },
  { id: 'automata', label: 'Automata', active: true },
  { id: 'generated-code', label: 'Generated Code', active: true },
  { id: 'security-analysis', label: 'Security', active: true },
  { id: 'blocklist-bloom', label: 'Blocklist & Bloom', active: true },
  { id: 'test-results', label: 'Test Results', active: true },
];

export interface AuditChecklistItem {
  readonly name: string;
  readonly passed: boolean;
  readonly detail: string;
}

export interface AuditStagePayload {
  readonly gate2_passed?: boolean;
  readonly decision?: string;
  readonly checklist?: readonly AuditChecklistItem[];
  readonly ok?: boolean;
  readonly hitlRequired?: boolean;
  readonly durationMs?: number;
  readonly telemetryCount?: number;
}

export interface BloomManifestProvenanceEntry {
  readonly source_id?: string;
  readonly source_type?: string;
  readonly raw_line_count?: number;
  readonly valid_entry_count?: number;
  readonly available?: boolean;
  readonly status_message?: string;
}

export interface BloomManifestPayload {
  readonly generator?: string;
  readonly substage?: string;
  readonly standards_profile?: string;
  readonly synthesis_status?: string;
  readonly provenance?: readonly BloomManifestProvenanceEntry[];
  readonly corpus_summary?: {
    readonly total_unique_canonical_entries?: number;
    readonly policy_compatible_unique_entries?: number;
    readonly owasp_asvs_v6_2_4_target?: number;
    readonly owasp_asvs_v6_2_4_satisfied?: boolean;
    readonly status_message?: string;
  };
  readonly bloom_filter?: {
    readonly filter_type?: string;
    readonly target_false_positive_probability?: number;
    readonly theoretical_expected_false_positive_probability?: number;
    readonly m_bits?: number;
    readonly m_bytes?: number;
    readonly k_hash_functions?: number;
    readonly hashing_algorithm?: string;
    readonly runtime_dictionary_dependency?: string;
  };
  readonly exact_verification?: {
    readonly architecture?: string;
    readonly exact_keys_count?: number;
    readonly lookup_complexity?: string;
    readonly total_embedded_bytes?: number;
    readonly false_positive_guarantee?: string;
  };
  readonly leetspeak_analysis?: {
    readonly heuristic?: string;
    readonly original_password_preservation?: string;
    readonly matching_rule?: string;
  };
  readonly standards_alignment?: {
    readonly nist_sp800_63b_4?: string;
    readonly owasp_asvs_5_0_0_v6_2_8?: string;
    readonly owasp_asvs_5_0_0_v6_2_4?: string;
    readonly disclaimer?: string;
  };
}

export interface EvaluateRulesBreakdown {
  readonly length?: {
    readonly passed?: boolean;
    readonly actual?: number;
    readonly minLength?: number;
    readonly maxLength?: number;
  };
  readonly uppercase?: { readonly passed?: boolean; readonly actual?: number; readonly required?: number };
  readonly lowercase?: { readonly passed?: boolean; readonly actual?: number; readonly required?: number };
  readonly digits?: { readonly passed?: boolean; readonly actual?: number; readonly required?: number };
  readonly special?: { readonly passed?: boolean; readonly actual?: number; readonly required?: number };
  readonly patterns?: {
    readonly passed?: boolean;
    readonly spacesFound?: number;
    readonly noSpacesRequired?: boolean;
    readonly sequentialViolation?: boolean;
    readonly repeatedViolation?: boolean;
    readonly dslBlacklistViolation?: boolean;
  };
  readonly blocklist?: {
    readonly passed?: boolean;
    readonly status?: string;
    readonly isCompromised?: boolean;
    readonly isLeetspeakVariant?: boolean;
    readonly matchedWord?: string | null;
  };
}

export interface EvaluateEntropyReport {
  readonly entropyBits?: number;
  readonly poolSize?: number;
  readonly strengthRating?: string;
  readonly advisory?: string;
}

export interface EvaluateDictionaryReport {
  readonly blocklistStatus?: string;
  readonly isCompromised?: boolean;
  readonly isLeetspeakVariant?: boolean;
  readonly matchedWord?: string | null;
  readonly normalizedForm?: string | null;
  readonly matchCategory?: string;
  readonly totalDictionaryTerms?: number;
  readonly dslBlacklistViolated?: boolean;
  readonly dslMatchedToken?: string | null;
  readonly leetspeak?: {
    readonly detectionLevel?: number;
    readonly detectionMethod?: string;
    readonly matchedCategory?: string;
    readonly hasSubstitutions?: boolean;
    readonly substitutionCount?: number;
  };
}

export interface EvaluateBloomCheckReport {
  readonly bloomAvailable?: boolean;
  readonly status?: string;
  readonly inBloomFilter?: boolean;
  readonly inExactTable?: boolean;
  readonly falsePositiveResolved?: boolean;
  readonly matchedCanonicalKey?: string | null;
  readonly diagnosticDetail?: string;
  readonly totalEntries?: number;
  readonly mBits?: number;
  readonly mBytes?: number;
  readonly k?: number;
  readonly targetFpr?: number;
  readonly theoreticalExpectedFpr?: number;
  readonly h1Hex?: string;
  readonly h2Hex?: string;
  readonly setBitsCount?: number;
  readonly probeCount?: number;
  readonly probeIndices?: readonly number[];
}

export interface PipelineEvaluateResponse {
  readonly runId: string;
  readonly policyName: string;
  readonly verdict: 'ACCEPT' | 'REJECT' | string;
  readonly accepted: boolean;
  readonly policyCompliant?: boolean;
  readonly securityApproved?: boolean;
  readonly recommendedAction?: string;
  readonly score?: number;
  readonly maxScore?: number;
  readonly tier?: string;
  readonly evaluationDurationMs?: number;
  readonly rules?: EvaluateRulesBreakdown;
  readonly ruleViolations?: readonly string[];
  readonly criticalFindings?: readonly string[];
  readonly advisoryNotes?: readonly string[];
  readonly composition?: {
    readonly length?: number;
    readonly uniqueChars?: number;
    readonly uppercase?: number;
    readonly lowercase?: number;
    readonly digits?: number;
    readonly special?: number;
    readonly spaces?: number;
  };
  readonly patterns?: {
    readonly hasViolations?: boolean;
    readonly repeatedChars?: readonly string[];
    readonly repeatedSubstrings?: readonly string[];
    readonly sequentialChars?: readonly string[];
    readonly simpleSequences?: readonly string[];
    readonly keyboardPatterns?: readonly string[];
  };
  readonly entropy?: EvaluateEntropyReport;
  readonly dictionary?: EvaluateDictionaryReport;
  readonly bloomCheck?: EvaluateBloomCheckReport;
  readonly durationsMs?: Record<string, number>;
}

export type EvaluatePasswordCallResult =
  | { readonly ok: true; readonly data: PipelineEvaluateResponse }
  | {
      readonly ok: false;
      readonly status: number;
      readonly code: string;
      readonly message: string;
      readonly retryAfterSeconds: number | null;
    };

function parseRetryAfterSeconds(raw: string | null): number | null {
  if (!raw) return null;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

export async function evaluatePipelinePassword(
  input: { readonly runId: string; readonly password: string },
  fetchImpl: typeof fetch = fetch,
): Promise<EvaluatePasswordCallResult> {
  const response = await fetchImpl('/compiler/api/pipeline/evaluate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    cache: 'no-store',
    body: JSON.stringify({
      runId: input.runId,
      password: input.password,
    }),
  });

  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const errObj =
      payload && typeof payload === 'object' && 'error' in payload
        ? (payload as { error?: { code?: string; message?: string } }).error
        : undefined;
    const code = typeof errObj?.code === 'string' ? errObj.code : `HTTP_${response.status}`;
    const serverMessage =
      typeof errObj?.message === 'string' && errObj.message.trim().length > 0
        ? errObj.message.trim()
        : `Password evaluation failed with HTTP ${response.status}.`;
    const retryAfterSeconds = parseRetryAfterSeconds(response.headers?.get('Retry-After') ?? null);
    const message =
      response.status === 429 && retryAfterSeconds !== null
        ? `Rate limit reached (${serverMessage}). Retry after ${retryAfterSeconds}s.`
        : response.status === 429
          ? `Rate limit reached: ${serverMessage}`
          : serverMessage;

    return {
      ok: false,
      status: response.status,
      code,
      message,
      retryAfterSeconds,
    };
  }

  return {
    ok: true,
    data: payload as PipelineEvaluateResponse,
  };
}

export const DEFAULT_DSL2_SAMPLE = [
  '# Enterprise Security Baseline (DSL 2.0)',
  'minLength 12',
  'maxLength 32',
  '',
  'require uppercase 1',
  'require lowercase 1',
  'require digit 2',
  'require special 1',
  '',
  'forbid spaces',
  'forbid sequence 3',
  'forbid repeated 3',
  '',
  'blacklist "password"',
  'blacklist "admin"',
  '',
  'strength minimum strong',
].join('\n');

export interface PipelineTelemetryItem {
  readonly agentId: string;
  readonly stage: string;
  readonly inputSummary?: string;
  readonly observation: string;
  readonly decision: string;
  readonly actionTaken: string;
  readonly evidence: string;
  readonly confidence: number;
  readonly resultStatus: string;
  readonly timestamp?: string;
}

export interface GuardStageResult {
  readonly isAttack?: boolean;
  readonly categoryName?: string;
  readonly riskLevel?: string;
  readonly attackPatternDetected?: string;
  readonly mitigationAction?: string;
  readonly explanation?: string;
  readonly ok?: boolean;
  readonly decision?: string | null;
}

export interface ConstraintsStageResult {
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minUpper?: number;
  readonly minLower?: number;
  readonly minDigit?: number;
  readonly minSpecial?: number;
  readonly noSpaces?: number;
  readonly maxSequence?: number;
  readonly maxRepeated?: number;
  readonly minStrength?: string;
  readonly blacklist?: readonly string[];
  readonly ok?: boolean;
  readonly decision?: string | null;
}

export interface TokenItem {
  readonly type: string;
  readonly lexeme: string;
  readonly line: number;
  readonly col: number;
}

export interface TokensStagePayload {
  readonly count: number;
  readonly items: readonly TokenItem[];
  readonly ok?: boolean;
  readonly decision?: string | null;
}

export interface AstNodeItem {
  readonly line: number;
  readonly col: number;
  readonly repr: string;
  readonly nodeType: string;
  readonly boundType?: string;
  readonly length?: number;
  readonly charClass?: string;
  readonly minCount?: number;
  readonly patternType?: string;
  readonly threshold?: number;
  readonly blacklistedWord?: string;
  readonly minimumLevel?: string;
}

export interface RepairCandidate {
  readonly id: string;
  readonly candidateText: string;
  readonly rationale: string;
  readonly confidence: number;
}

export interface AstStagePayload {
  readonly nodeCount: number;
  readonly nodes: readonly AstNodeItem[];
  readonly hitlRequired?: boolean;
  readonly candidates?: readonly RepairCandidate[];
  readonly ok?: boolean;
  readonly decision?: string | null;
}

export interface AutomataMetrics {
  readonly nfaStateCount: number;
  readonly rawDfaStateCount: number;
  readonly minDfaStateCount: number;
  readonly compressionRatio: number;
}

export interface AutomataReference {
  readonly available: boolean;
  readonly sizeBytes?: number;
  readonly fetchUrl: string;
  readonly metrics?: AutomataMetrics;
}

export interface IrStagePayload {
  readonly originalNodeCount?: number;
  readonly optimizedNodeCount?: number;
  readonly semanticEquivalence?: boolean;
  readonly length?: { readonly minLength: number; readonly maxLength: number };
  readonly charClass?: {
    readonly minUpper: number;
    readonly minLower: number;
    readonly minDigit: number;
    readonly minSpecial: number;
  };
  readonly pattern?: {
    readonly forbidSpaces: boolean;
    readonly sequenceLimit: number;
    readonly repetitionLimit: number;
  };
  readonly security?: {
    readonly strengthRequirement: string;
    readonly blacklist: readonly string[];
  };
  readonly automata?: AutomataReference | null;
  readonly ok?: boolean;
  readonly decision?: string | null;
}

export interface AutomataDfaState {
  readonly id: number;
  readonly isAccepting?: boolean;
  readonly isRejectState?: boolean;
  readonly defaultTransition?: number;
  readonly transitions?:
    | Readonly<Record<string, number>>
    | readonly (readonly [number, number])[]
    | readonly number[];
}

export interface AutomataStagePayload {
  readonly metrics?: AutomataMetrics;
  readonly optimizations?: readonly {
    readonly redundantConstraint?: string;
    readonly optimizationApplied?: string;
  }[];
  readonly dfa?: {
    readonly startState: number;
    readonly stateCount: number;
    readonly rawDfaStateCount?: number;
    readonly acceptingStates?: readonly number[];
    readonly rejectStates?: readonly number[];
    readonly states?: readonly AutomataDfaState[];
  };
}

export interface ValidatorStagePayload {
  readonly artifactId?: string;
  readonly cppSizeBytes?: number;
  readonly sha256Hex?: string;
  readonly bloomManifest?: Readonly<Record<string, unknown>> | null;
  readonly ok?: boolean;
  readonly decision?: string | null;
}

export interface PipelineCompileResponse {
  readonly runId: string;
  readonly ok: boolean;
  readonly blockedAt?: string;
  readonly hitlRequired: boolean;
  readonly policyId?: string;
  readonly artifact?: {
    readonly id: string;
    readonly cppSizeBytes: number;
    readonly sha256Hex: string;
  };
  readonly stages: {
    readonly guard: GuardStageResult | null;
    readonly tokens: TokensStagePayload | null;
    readonly ast: AstStagePayload | null;
    readonly constraints: ConstraintsStageResult | null;
    readonly ir: IrStagePayload | null;
    readonly validator: ValidatorStagePayload | null;
    readonly audit: { readonly gate2_passed?: boolean; readonly decision?: string | null; readonly ok?: boolean } | null;
    readonly test: { readonly conformance_rate?: number; readonly tests_passed?: number; readonly tests_total?: number; readonly ok?: boolean } | null;
  };
  readonly telemetry: readonly PipelineTelemetryItem[];
  readonly durationsMs: Readonly<Record<string, number>>;
}

export interface PipelineRunSummaryItem {
  readonly runId: string;
  readonly policyName: string;
  readonly policyId?: string | null;
  readonly artifactId?: string | null;
  readonly ok: boolean;
  readonly blockedAt: string | null;
  readonly hitlRequired: boolean;
  readonly metrics?: Readonly<Record<string, unknown>>;
  readonly durationsMs?: Readonly<Record<string, number>>;
  readonly createdAt: string;
  readonly completedAt?: string;
}

export interface PipelineRunDetailDto extends PipelineRunSummaryItem {
  readonly policySha256?: string;
  readonly dslSource?: string | null;
  readonly durationsMs?: Readonly<Record<string, number>>;
}

export interface PipelineRunStageIndexItem {
  readonly stageName: string;
  readonly sizeBytes: number;
  readonly createdAt: string;
  readonly fetchUrl: string;
}

export interface PipelineRunDetailResponse {
  readonly run: PipelineRunDetailDto;
  readonly stages: readonly PipelineRunStageIndexItem[];
}

export interface PipelineStageEnvelope<T> {
  readonly runId: string;
  readonly stageName: string;
  readonly sizeBytes: number;
  readonly createdAt: string;
  readonly payload: T;
}

export type PipelineStageTelemetryResponse = PipelineStageEnvelope<readonly PipelineTelemetryItem[]>;

export interface ExtractedPipelineError {
  readonly stage: string;
  readonly line: number | null;
  readonly col: number | null;
  readonly message: string;
  readonly detail: string | null;
}

export type FetchResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly status: number; readonly code: string; readonly message: string };

const BLOCKED_TELEMETRY_STATUSES = new Set([
  'BLOCK',
  'REJECT',
  'FAILED',
  'HALTED',
  'ATTACK_BLOCKED',
]);

export function parseLineColumnInfo(text: string): { readonly line: number | null; readonly col: number | null } {
  const lineMatch = /\bline\s+(\d+)\b/i.exec(text);
  const colMatch = /\bcol(?:umn)?\s+(\d+)\b/i.exec(text);
  return {
    line: lineMatch ? Number.parseInt(lineMatch[1]!, 10) : null,
    col: colMatch ? Number.parseInt(colMatch[1]!, 10) : null,
  };
}

/**
 * Extracts structured, user-readable compiler errors with line/column info from
 * guard, AST HITL, and O-A-D-A-V telemetry records without leaking paths or secrets.
 */
export function extractPipelineErrors(
  result: Pick<PipelineCompileResponse, 'ok' | 'blockedAt' | 'hitlRequired' | 'stages' | 'telemetry'>,
): ExtractedPipelineError[] {
  const errors: ExtractedPipelineError[] = [];
  const seen = new Set<string>();

  const guard = result.stages.guard;
  if (guard && (guard.isAttack || guard.ok === false)) {
    const message = guard.explanation || guard.attackPatternDetected || 'Blocked by Policy Input Guard.';
    const loc = parseLineColumnInfo(message);
    const key = `guard:${message}`;
    seen.add(key);
    errors.push({
      stage: 'AGENT-00-INPUT-GUARD',
      line: loc.line,
      col: loc.col,
      message,
      detail: guard.categoryName ? `${guard.categoryName} (${guard.riskLevel ?? 'BLOCK'})` : null,
    });
  }

  for (const item of result.telemetry) {
    if (!BLOCKED_TELEMETRY_STATUSES.has(item.resultStatus)) {
      continue;
    }
    const combined = `${item.observation} ${item.evidence} ${item.decision}`;
    const loc = parseLineColumnInfo(combined);
    const message =
      item.evidence && item.evidence !== item.observation
        ? item.evidence
        : item.observation || item.decision;
    const key = `${item.agentId}:${message}`;
    if (seen.has(key)) {
      continue;
    }
    if (
      (item.stage === 'VERIFY' || item.stage === 'ACT') &&
      errors.some((e) => e.stage === item.agentId)
    ) {
      continue;
    }
    seen.add(key);
    errors.push({
      stage: item.agentId,
      line: loc.line,
      col: loc.col,
      message,
      detail: item.decision || null,
    });
  }

  if (result.hitlRequired && result.stages.ast?.candidates?.length) {
    const candidatesText = result.stages.ast.candidates
      .map((c) => `${c.id}: ${c.candidateText}`)
      .join(' | ');
    errors.push({
      stage: 'AGENT-02-SYNTAX (HITL)',
      line: null,
      col: null,
      message: 'Ambiguous incomplete rule requires human repair selection.',
      detail: candidatesText,
    });
  }

  if (!result.ok && errors.length === 0) {
    errors.push({
      stage: result.blockedAt ? `stage:${result.blockedAt}` : 'pipeline',
      line: null,
      col: null,
      message: `Pipeline rejected policy at ${result.blockedAt ?? 'unknown stage'}.`,
      detail: null,
    });
  }

  return errors;
}

async function parseErrorEnvelope(
  res: Response,
  fallbackMessage: string,
): Promise<{ readonly status: number; readonly code: string; readonly message: string }> {
  const json = (await res.json().catch(() => null)) as {
    error?: { code?: string; message?: string };
  } | null;
  return {
    status: res.status,
    code: json?.error?.code ?? 'HTTP_ERROR',
    message: json?.error?.message ?? fallbackMessage,
  };
}

export async function compilePipelinePolicy(
  input: {
    readonly name: string;
    readonly dslSource: string;
    readonly approvedRepair?: 'A' | 'B';
  },
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<PipelineCompileResponse>> {
  try {
    const res = await fetchImpl('/compiler/api/pipeline/compile', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: input.name,
        dslSource: input.dslSource,
        ...(input.approvedRepair ? { approvedRepair: input.approvedRepair } : {}),
      }),
    });
    if (!res.ok) {
      const err = await parseErrorEnvelope(res, 'Policy compilation request was rejected.');
      return { ok: false, ...err };
    }
    const data = (await res.json()) as PipelineCompileResponse;
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach compiler pipeline server.',
    };
  }
}

export async function fetchPipelineRunStage<T>(
  runId: string,
  stage: PipelineStageName,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<PipelineStageEnvelope<T>>> {
  try {
    const res = await fetchImpl(
      `/compiler/api/pipeline/runs/${encodeURIComponent(runId)}/stages/${encodeURIComponent(stage)}`,
      {
        method: 'GET',
        credentials: 'same-origin',
      },
    );
    if (!res.ok) {
      const err = await parseErrorEnvelope(res, `Unable to load stage "${stage}" for this run.`);
      return { ok: false, ...err };
    }
    const data = (await res.json()) as PipelineStageEnvelope<T>;
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: `Unable to reach stage "${stage}" endpoint.`,
    };
  }
}

export async function fetchPipelineRunTelemetry(
  runId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<PipelineStageTelemetryResponse>> {
  return fetchPipelineRunStage<readonly PipelineTelemetryItem[]>(runId, 'telemetry', fetchImpl);
}

export function resolveSafeAutomataFetchUrl(
  runId: string,
  ref?: AutomataReference | null,
): string | null {
  if (ref && !ref.available) {
    return null;
  }
  const candidate = ref?.fetchUrl?.trim();
  if (candidate && candidate.startsWith('/compiler/api/pipeline/runs/')) {
    return candidate;
  }
  return `/compiler/api/pipeline/runs/${encodeURIComponent(runId)}/stages/automata`;
}

export async function fetchAutomataFromReference(
  runId: string,
  ref?: AutomataReference | null,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<PipelineStageEnvelope<AutomataStagePayload>>> {
  const safeUrl = resolveSafeAutomataFetchUrl(runId, ref);
  if (!safeUrl) {
    return {
      ok: false,
      status: 404,
      code: 'STAGE_NOT_FOUND',
      message: 'Automata DFA graph is unavailable for this run.',
    };
  }
  try {
    const res = await fetchImpl(safeUrl, {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!res.ok) {
      const err = await parseErrorEnvelope(res, 'Unable to load automata DFA graph.');
      return { ok: false, ...err };
    }
    const data = (await res.json()) as PipelineStageEnvelope<AutomataStagePayload>;
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach automata stage endpoint.',
    };
  }
}

export async function fetchArtifactSourceText(
  artifactId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly code: string; readonly sha256Hex: string | null }>> {
  try {
    const linkRes = await fetchImpl(
      `/compiler/api/artifacts/${encodeURIComponent(artifactId)}/export-link`,
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      },
    );
    if (!linkRes.ok) {
      const err = await parseErrorEnvelope(
        linkRes,
        'Unable to authorize read-only validator preview.',
      );
      return { ok: false, ...err };
    }
    const linkJson = (await linkRes.json()) as { readonly downloadUrl?: string };
    const downloadUrl = linkJson.downloadUrl?.trim();
    if (!downloadUrl || !downloadUrl.startsWith('/compiler/api/artifacts/')) {
      return {
        ok: false,
        status: 500,
        code: 'INVALID_DOWNLOAD_URL',
        message: 'Server returned an unexpected artifact download link.',
      };
    }

    const codeRes = await fetchImpl(downloadUrl, {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!codeRes.ok) {
      const err = await parseErrorEnvelope(codeRes, 'Unable to load generated validator C++ source.');
      return { ok: false, ...err };
    }
    const code = await codeRes.text();
    const sha256Hex = codeRes.headers.get('X-Artifact-SHA256');
    return { ok: true, data: { code, sha256Hex } };
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach protected artifact endpoint.',
    };
  }
}

export async function fetchPipelineRunsList(
  limit = 10,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly runs: readonly PipelineRunSummaryItem[]; readonly nextCursor: string | null }>> {
  return fetchPipelineRunsPage({ limit }, fetchImpl);
}

export async function fetchPipelineRunsPage(
  opts: { readonly limit?: number; readonly cursor?: string | null } = {},
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly runs: readonly PipelineRunSummaryItem[]; readonly nextCursor: string | null }>> {
  const limit = opts.limit ?? 10;
  const params = new URLSearchParams({ limit: String(limit) });
  if (opts.cursor) {
    params.set('cursor', opts.cursor);
  }
  try {
    const res = await fetchImpl(`/compiler/api/pipeline/runs?${params.toString()}`, {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!res.ok) {
      const err = await parseErrorEnvelope(res, 'Unable to load recent pipeline runs.');
      return { ok: false, ...err };
    }
    const raw = (await res.json()) as {
      readonly runs: readonly PipelineRunSummaryItem[];
      readonly nextCursor?: string | null;
    };
    return {
      ok: true,
      data: {
        runs: raw.runs ?? [],
        nextCursor: raw.nextCursor ?? null,
      },
    };
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach pipeline runs endpoint.',
    };
  }
}

export type BenchmarkJobStatus =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'INTERRUPTED'
  | string;

export type BenchmarkResultStatus = 'passed' | 'failed' | 'skipped' | 'error';

export interface BenchmarkSummaryBreakdown {
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly error: number;
}

export interface BenchmarkJobSummary {
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly error: number;
  readonly passRatePct?: number;
  readonly riskMatchCount?: number;
  readonly riskMismatchCount?: number;
  readonly byBlockedAt?: Readonly<Record<string, number>>;
  readonly byRoute?: Readonly<Record<string, BenchmarkSummaryBreakdown>>;
  readonly byCategory?: Readonly<Record<string, BenchmarkSummaryBreakdown>>;
  readonly avgDurationMs?: number;
  readonly p95DurationMs?: number;
  readonly totalDurationMs?: number;
}

export interface BenchmarkJobDto {
  readonly jobId: string;
  readonly status: BenchmarkJobStatus;
  readonly totalCount: number;
  readonly completedCount: number;
  readonly progressPct: number;
  readonly createdAt: string;
  readonly startedAt?: string | null;
  readonly finishedAt?: string | null;
  readonly errorCode?: string | null;
  readonly summary?: BenchmarkJobSummary | null;
}

export interface BenchmarkResultRowDto {
  readonly jobId: string;
  readonly scenarioId: string;
  readonly category: string;
  readonly route: string;
  readonly status: BenchmarkResultStatus;
  readonly expectedVerdict: string;
  readonly actualVerdict: string | null;
  readonly expectedRisk: string | null;
  readonly actualRisk: string | null;
  readonly blockedAt: string | null;
  readonly riskMatch: boolean;
  readonly reason: string;
  readonly durationMs: number;
}

export type TestSuiteKind = 'curated' | 'stress';

export interface TestSuiteCaseItem {
  readonly id: string;
  readonly category: string;
  readonly description?: string;
  readonly expected?: string;
  readonly expectedOutcome: 'ACCEPT' | 'REJECT' | string;
  readonly actualVerdict: 'ACCEPT' | 'REJECT' | string;
  readonly actual?: string;
  readonly reasons?: readonly string[];
  readonly matched: boolean;
  readonly durationMs: number;
}

export interface TestSuiteStagePayload {
  readonly suite?: TestSuiteKind;
  readonly suiteLabel?: string;
  readonly totalCases: number;
  readonly matchedCount: number;
  readonly mismatchCount: number;
  readonly passRate: number;
  readonly acceptedCount: number;
  readonly rejectedCount: number;
  readonly durationMs: number;
  readonly mismatches?: readonly TestSuiteCaseItem[];
  readonly cases: readonly TestSuiteCaseItem[];
}

export interface TestSuiteRunResponse extends TestSuiteStagePayload {
  readonly runId: string;
  readonly stageName: 'test_suite';
  readonly fetchUrl: string;
}

export interface AttackSimSummary {
  readonly totalTests: number;
  readonly truePositives: number;
  readonly trueNegatives: number;
  readonly falsePositives: number;
  readonly falseNegatives: number;
  readonly precision: number;
  readonly recall: number;
  readonly f1Score: number;
  readonly falsePositiveRate: number;
  readonly attackBlockRate: number;
  readonly averageLatencyMs?: number;
}

export interface AttackSimTargetAssessment {
  readonly isAttack: boolean;
  readonly category?: string;
  readonly categoryName?: string;
  readonly riskLevel?: string;
  readonly riskScore?: number;
  readonly mitigationAction?: string;
  readonly attackPatternDetected?: string;
  readonly explanation?: string;
}

export interface AttackSimCategorySummary {
  readonly category: string;
  readonly label: string;
  readonly totalCases: number;
  readonly detectedCount: number;
  readonly blockedCount: number;
  readonly falsePositives?: number;
  readonly falseNegatives?: number;
  readonly passRatePct: number;
  readonly avgLatencyMs?: number;
}

export interface AttackSimCaseItem {
  readonly id: string;
  readonly name: string;
  readonly expectedCategory: string;
  readonly predictedCategory?: string;
  readonly isMalicious?: boolean;
  readonly detectedAsAttack: boolean;
  readonly blocked: boolean;
  readonly passed: boolean;
  readonly riskLevel?: string;
  readonly riskScore?: number;
  readonly mitigationAction?: string;
  readonly attackPatternDetected?: string;
  readonly explanation?: string;
  readonly description?: string;
  readonly detectionLatencyMs?: number;
}

export interface AttackSimStagePayload {
  readonly summary?: AttackSimSummary;
  readonly targetPolicyAssessment?: AttackSimTargetAssessment;
  readonly categories?: readonly AttackSimCategorySummary[];
  readonly cases?: readonly AttackSimCaseItem[];
  readonly durationMs?: number;
}

export interface AttackSimRunResponse extends AttackSimStagePayload {
  readonly runId: string;
  readonly stageName: 'attacks';
  readonly fetchUrl: string;
}

export function isActiveBenchmarkStatus(status: string | undefined | null): boolean {
  return status === 'queued' || status === 'running';
}

export function computeBenchmarkPollDelayMs(
  attempt: number,
  initialDelayMs = 800,
  maxDelayMs = 8000,
): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  return Math.min(maxDelayMs, Math.round(initialDelayMs * 1.5 ** safeAttempt));
}

async function requestPipelineJson<T>(
  url: string,
  init: RequestInit,
  fallbackMessage: string,
  networkMessage: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<T>> {
  try {
    const res = await fetchImpl(url, {
      credentials: 'same-origin',
      ...init,
    });
    if (!res.ok) {
      const err = await parseErrorEnvelope(res, fallbackMessage);
      return { ok: false, ...err };
    }
    const data = (await res.json()) as T;
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: networkMessage,
    };
  }
}

export async function startBenchmarkJob(
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly jobId: string; readonly status: BenchmarkJobStatus; readonly totalCount: number }>> {
  return requestPipelineJson(
    '/compiler/api/pipeline/benchmark/jobs',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    },
    'Unable to start benchmark job.',
    'Unable to reach benchmark job endpoint.',
    fetchImpl,
  );
}

export async function listBenchmarkJobs(
  limit = 10,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly jobs: readonly BenchmarkJobDto[]; readonly nextCursor: string | null }>> {
  return requestPipelineJson(
    `/compiler/api/pipeline/benchmark/jobs?limit=${encodeURIComponent(String(limit))}`,
    { method: 'GET' },
    'Unable to list benchmark jobs.',
    'Unable to reach benchmark jobs endpoint.',
    fetchImpl,
  );
}

export async function fetchBenchmarkJob(
  jobId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly job: BenchmarkJobDto }>> {
  return requestPipelineJson(
    `/compiler/api/pipeline/benchmark/jobs/${encodeURIComponent(jobId)}`,
    { method: 'GET' },
    'Unable to load benchmark job status.',
    'Unable to reach benchmark job status endpoint.',
    fetchImpl,
  );
}

export async function fetchBenchmarkJobResults(
  jobId: string,
  statusFilter?: BenchmarkResultStatus | null,
  fetchImpl: typeof fetch = fetch,
): Promise<
  FetchResult<{
    readonly jobId: string;
    readonly statusFilter: string | null;
    readonly count: number;
    readonly results: readonly BenchmarkResultRowDto[];
  }>
> {
  const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
  return requestPipelineJson(
    `/compiler/api/pipeline/benchmark/jobs/${encodeURIComponent(jobId)}/results${qs}`,
    { method: 'GET' },
    'Unable to load benchmark job results.',
    'Unable to reach benchmark results endpoint.',
    fetchImpl,
  );
}

export async function cancelBenchmarkJob(
  jobId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly job: BenchmarkJobDto }>> {
  return requestPipelineJson(
    `/compiler/api/pipeline/benchmark/jobs/${encodeURIComponent(jobId)}/cancel`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    },
    'Unable to cancel benchmark job.',
    'Unable to reach benchmark cancel endpoint.',
    fetchImpl,
  );
}

export async function deleteBenchmarkJob(
  jobId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<{ readonly ok: boolean; readonly deletedJobId: string }>> {
  return requestPipelineJson(
    `/compiler/api/pipeline/benchmark/jobs/${encodeURIComponent(jobId)}`,
    { method: 'DELETE' },
    'Unable to delete benchmark job.',
    'Unable to reach benchmark delete endpoint.',
    fetchImpl,
  );
}

export async function executePipelineTestSuite(
  input: {
    readonly runId: string;
    readonly suite: TestSuiteKind;
    readonly approvedRepair?: 'A' | 'B';
  },
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<TestSuiteRunResponse>> {
  return requestPipelineJson(
    '/compiler/api/pipeline/test-suite',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        runId: input.runId,
        suite: input.suite,
        ...(input.approvedRepair ? { approvedRepair: input.approvedRepair } : {}),
      }),
    },
    'Batch test suite execution failed.',
    'Unable to reach test-suite endpoint.',
    fetchImpl,
  );
}

export async function executeAttackSimulation(
  input: { readonly runId: string },
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<AttackSimRunResponse>> {
  return requestPipelineJson(
    '/compiler/api/pipeline/simulate-attacks',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ runId: input.runId }),
    },
    'Attack simulation failed.',
    'Unable to reach simulate-attacks endpoint.',
    fetchImpl,
  );
}

export async function fetchPipelineRunDetail(
  runId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchResult<PipelineRunDetailResponse>> {
  return requestPipelineJson(
    `/compiler/api/pipeline/runs/${encodeURIComponent(runId)}`,
    { method: 'GET' },
    'Unable to load pipeline run details.',
    'Unable to reach pipeline run detail endpoint.',
    fetchImpl,
  );
}

export async function deletePipelineRun(
  runId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<
  FetchResult<{
    readonly ok: boolean;
    readonly deletedRunId: string;
    readonly deletedArtifactId: string | null;
    readonly deletedPolicyId: string | null;
  }>
> {
  return requestPipelineJson(
    `/compiler/api/pipeline/runs/${encodeURIComponent(runId)}`,
    { method: 'DELETE' },
    'Unable to delete pipeline run.',
    'Unable to reach pipeline run delete endpoint.',
    fetchImpl,
  );
}
