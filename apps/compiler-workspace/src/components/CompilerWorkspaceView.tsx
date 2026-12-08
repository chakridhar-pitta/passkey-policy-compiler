'use client';

import { useCallback, useState } from 'react';
import type { SafeCompilerAuditRow, SavedPolicyRecord } from '@/db/session-store';
import {
  type AstStagePayload,
  type AttackSimStagePayload,
  type AuditStagePayload,
  type AutomataReference,
  type AutomataStagePayload,
  type BenchmarkJobDto,
  type BenchmarkResultRowDto,
  type BenchmarkResultStatus,
  cancelBenchmarkJob,
  compilePipelinePolicy,
  type ConstraintsStageResult,
  DEFAULT_DSL2_SAMPLE,
  deleteBenchmarkJob,
  deletePipelineRun,
  evaluatePipelinePassword,
  executeAttackSimulation,
  executePipelineTestSuite,
  fetchArtifactSourceText,
  fetchAutomataFromReference,
  fetchBenchmarkJob,
  fetchBenchmarkJobResults,
  fetchPipelineRunDetail,
  fetchPipelineRunsPage,
  fetchPipelineRunStage,
  type GuardStageResult,
  type IrStagePayload,
  isActiveBenchmarkStatus,
  listBenchmarkJobs,
  type LogsSubTabId,
  type PipelineCompileResponse,
  type PipelineEvaluateResponse,
  type PipelineRunSummaryItem,
  type PipelineStageName,
  type PipelineTelemetryItem,
  startBenchmarkJob,
  type StudioTabId,
  type TestSuiteKind,
  type TestSuiteStagePayload,
  type TokensStagePayload,
  type ValidatorStagePayload,
  WORKSPACE_TABS,
} from '@/lib/compiler/pipeline-client';
import { AttackSimulatorTabPanel } from './AttackSimulatorTabPanel';
import { BenchmarkTabPanel } from './BenchmarkTabPanel';
import { CompilerTabPanel } from './CompilerTabPanel';
import { type StageSlotState } from './LogsStageViewers';
import { LogsTabPanel } from './LogsTabPanel';
import {
  type PasswordTestRequestError,
  PasswordTestTabPanel,
} from './PasswordTestTabPanel';
import { RunHistorySection } from './RunHistorySection';

export interface CompilerWorkspaceViewProps {
  initialPolicies: SavedPolicyRecord[];
  initialAuditEvents: SafeCompilerAuditRow[];
  recentPasskeyVerified: boolean;
}

const IDLE_SLOT: StageSlotState<never> = {
  status: 'idle',
  data: null,
  message: null,
  code: null,
};

function getIdleSlot<T>(): StageSlotState<T> {
  return IDLE_SLOT;
}

export function CompilerWorkspaceView({
  initialPolicies,
  initialAuditEvents,
  recentPasskeyVerified,
}: Readonly<CompilerWorkspaceViewProps>) {
  const [activeTab, setActiveTab] = useState<StudioTabId>('compiler');
  const [activeLogsSubTab, setActiveLogsSubTab] =
    useState<LogsSubTabId>('telemetry-diagnostics');

  const [policyName, setPolicyName] = useState('Enterprise DSL 2.0');
  const [dslSource, setDslSource] = useState(DEFAULT_DSL2_SAMPLE);
  const [compiling, setCompiling] = useState(false);
  const [compileRequestError, setCompileRequestError] = useState<string | null>(null);
  const [compileResult, setCompileResult] = useState<PipelineCompileResponse | null>(null);

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [recentRuns, setRecentRuns] = useState<PipelineRunSummaryItem[]>([]);
  const [runsNextCursor, setRunsNextCursor] = useState<string | null>(null);
  const [runsHasLoaded, setRunsHasLoaded] = useState(false);
  const [runsLoading, setRunsLoading] = useState(false);
  const [runsLoadingMore, setRunsLoadingMore] = useState(false);
  const [runsError, setRunsError] = useState<string | null>(null);
  const [openingRunId, setOpeningRunId] = useState<string | null>(null);
  const [deletingRunId, setDeletingRunId] = useState<string | null>(null);

  const [evaluating, setEvaluating] = useState(false);
  const [evaluateError, setEvaluateError] = useState<PasswordTestRequestError | null>(null);
  const [evaluateResult, setEvaluateResult] = useState<PipelineEvaluateResponse | null>(null);

  const [selectedTestSuite, setSelectedTestSuite] = useState<TestSuiteKind>('curated');
  const [testSuiteRunning, setTestSuiteRunning] = useState(false);
  const [testSuiteError, setTestSuiteError] = useState<string | null>(null);

  const [attackSimRunning, setAttackSimRunning] = useState(false);
  const [attackSimError, setAttackSimError] = useState<string | null>(null);

  const [benchmarkJobs, setBenchmarkJobs] = useState<BenchmarkJobDto[]>([]);
  const [benchmarkJobsLoading, setBenchmarkJobsLoading] = useState(false);
  const [selectedBenchmarkJobId, setSelectedBenchmarkJobId] = useState<string | null>(null);
  const [benchmarkResults, setBenchmarkResults] = useState<BenchmarkResultRowDto[]>([]);
  const [benchmarkResultsLoading, setBenchmarkResultsLoading] = useState(false);
  const [benchmarkStatusFilter, setBenchmarkStatusFilter] =
    useState<BenchmarkResultStatus | null>(null);
  const [benchmarkActionBusy, setBenchmarkActionBusy] = useState(false);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);

  const [stageCache, setStageCache] = useState<Record<string, StageSlotState<unknown>>>({});
  const [codeCache, setCodeCache] = useState<
    Record<string, StageSlotState<{ readonly code: string; readonly sha256Hex: string | null }>>
  >({});

  const [policies, setPolicies] = useState<SavedPolicyRecord[]>(initialPolicies);
  const [auditEvents, setAuditEvents] = useState<SafeCompilerAuditRow[]>(initialAuditEvents);
  const [exportStatus, setExportStatus] = useState<{
    readonly tone: 'success' | 'error' | 'warning';
    readonly text: string;
    readonly showStepUpLink?: boolean;
  } | null>(null);
  const [exportBusy, setExportBusy] = useState(false);

  const refreshPolicies = useCallback(async (): Promise<void> => {
    const res = await fetch('/compiler/api/policies', {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!res.ok) {
      return;
    }
    const json = (await res.json()) as {
      policies: SavedPolicyRecord[];
      auditEvents: SafeCompilerAuditRow[];
    };
    setPolicies(json.policies);
    setAuditEvents(json.auditEvents);
  }, []);

  const loadRunsList = useCallback(async (): Promise<void> => {
    setRunsLoading(true);
    setRunsError(null);
    try {
      const res = await fetchPipelineRunsPage({ limit: 10 });
      if (res.ok) {
        setRecentRuns([...res.data.runs]);
        setRunsNextCursor(res.data.nextCursor);
        setRunsHasLoaded(true);
        setSelectedRunId((prev) => prev ?? res.data.runs[0]?.runId ?? null);
      } else {
        setRunsError(res.message);
      }
    } catch {
      setRunsError('Unable to reach pipeline runs list endpoint.');
    } finally {
      setRunsLoading(false);
    }
  }, []);

  const loadMoreRuns = useCallback(async (): Promise<void> => {
    if (!runsNextCursor || runsLoadingMore || runsLoading) {
      return;
    }
    setRunsLoadingMore(true);
    setRunsError(null);
    try {
      const res = await fetchPipelineRunsPage({ limit: 10, cursor: runsNextCursor });
      if (!res.ok) {
        setRunsError(res.message);
        return;
      }
      setRecentRuns((prev) => {
        const seen = new Set(prev.map((r) => r.runId));
        const appended = res.data.runs.filter((r) => !seen.has(r.runId));
        return [...prev, ...appended];
      });
      setRunsNextCursor(res.data.nextCursor);
    } catch {
      setRunsError('Unable to load older pipeline runs.');
    } finally {
      setRunsLoadingMore(false);
    }
  }, [runsNextCursor, runsLoadingMore, runsLoading]);

  async function handleOpenRun(runId: string): Promise<void> {
    if (openingRunId || deletingRunId) {
      return;
    }
    setOpeningRunId(runId);
    setRunsError(null);
    try {
      const res = await fetchPipelineRunDetail(runId);
      if (!res.ok) {
        setRunsError(res.message);
        return;
      }
      setPolicyName(res.data.run.policyName);
      if (res.data.run.dslSource) {
        setDslSource(res.data.run.dslSource);
      }
      setSelectedRunId(runId);
      setEvaluateError(null);
      setEvaluateResult((prev) => (prev?.runId === runId ? prev : null));
      setActiveLogsSubTab('telemetry-diagnostics');
      setActiveTab('logs');
      void loadStageForRun(runId, 'telemetry', false);
    } catch {
      setRunsError('Unable to open selected pipeline run.');
    } finally {
      setOpeningRunId(null);
    }
  }

  async function handleDeleteRun(runId: string): Promise<void> {
    if (deletingRunId || openingRunId) {
      return;
    }
    setDeletingRunId(runId);
    setRunsError(null);
    try {
      const res = await deletePipelineRun(runId);
      if (!res.ok) {
        setRunsError(res.message);
        return;
      }
      setRecentRuns((prev) => {
        const remaining = prev.filter((r) => r.runId !== runId);
        setSelectedRunId((cur) => (cur === runId ? (remaining[0]?.runId ?? null) : cur));
        return remaining;
      });
      setStageCache((prev) => {
        const next: Record<string, StageSlotState<unknown>> = {};
        const prefix = `${runId}:`;
        for (const [key, val] of Object.entries(prev)) {
          if (!key.startsWith(prefix)) {
            next[key] = val;
          }
        }
        return next;
      });
      setEvaluateResult((prev) => (prev?.runId === runId ? null : prev));
      setCompileResult((prev) => (prev?.runId === runId ? null : prev));
      await refreshPolicies();
    } catch {
      setRunsError('Unable to delete pipeline run.');
    } finally {
      setDeletingRunId(null);
    }
  }

  const setSlot = useCallback((key: string, next: StageSlotState<unknown>): void => {
    setStageCache((prev) => ({ ...prev, [key]: next }));
  }, []);

  const loadArtifactCode = useCallback(
    async (artifactId: string, force = false): Promise<void> => {
      if (!force && codeCache[artifactId]?.status === 'ready') {
        return;
      }
      setCodeCache((prev) => ({
        ...prev,
        [artifactId]: { status: 'loading', data: null, message: null, code: null },
      }));
      const res = await fetchArtifactSourceText(artifactId);
      if (res.ok) {
        setCodeCache((prev) => ({
          ...prev,
          [artifactId]: { status: 'ready', data: res.data, message: null, code: null },
        }));
      } else if (res.code === 'STEP_UP_REQUIRED' || res.status === 404) {
        setCodeCache((prev) => ({
          ...prev,
          [artifactId]: {
            status: 'unavailable',
            data: null,
            message:
              res.code === 'STEP_UP_REQUIRED'
                ? 'C++ source preview requires recent passkey verification (STEP_UP_REQUIRED).'
                : res.message,
            code: res.code,
          },
        }));
      } else {
        setCodeCache((prev) => ({
          ...prev,
          [artifactId]: {
            status: 'error',
            data: null,
            message: res.message,
            code: res.code,
          },
        }));
      }
    },
    [codeCache],
  );

  const loadStageForRun = useCallback(
    async (runId: string, stage: PipelineStageName, force = false): Promise<unknown | null> => {
      const cacheKey = `${runId}:${stage}`;
      const existing = stageCache[cacheKey];
      if (!force && existing && (existing.status === 'ready' || existing.status === 'loading')) {
        return existing.data;
      }
      setSlot(cacheKey, { status: 'loading', data: null, message: null, code: null });
      const res = await fetchPipelineRunStage<unknown>(runId, stage);
      if (res.ok) {
        setSlot(cacheKey, { status: 'ready', data: res.data.payload, message: null, code: null });
        return res.data.payload;
      }
      const nextStatus = res.status === 404 ? 'unavailable' : 'error';
      setSlot(cacheKey, {
        status: nextStatus,
        data: null,
        message:
          res.status === 404
            ? `Stage "${stage}" output is unavailable for this run.`
            : res.message,
        code: res.code,
      });
      return null;
    },
    [stageCache, setSlot],
  );

  const loadAutomataLazily = useCallback(
    async (runId: string, force = false): Promise<void> => {
      const autoKey = `${runId}:automata`;
      const existing = stageCache[autoKey];
      if (!force && existing && (existing.status === 'ready' || existing.status === 'loading')) {
        return;
      }

      // Resolve reference from compileResult (if same run) or cached/lazy IR stage
      let ref: AutomataReference | null =
        compileResult?.runId === runId ? (compileResult.stages.ir?.automata ?? null) : null;

      if (!ref) {
        const irCached = stageCache[`${runId}:ir`];
        if (irCached?.status === 'ready' && irCached.data) {
          ref = (irCached.data as IrStagePayload).automata ?? null;
        } else if (!irCached || force) {
          const irLoaded = (await loadStageForRun(runId, 'ir', force)) as IrStagePayload | null;
          ref = irLoaded?.automata ?? null;
        }
      }

      if (ref && !ref.available) {
        setSlot(autoKey, {
          status: 'unavailable',
          data: null,
          message: 'Automata DFA graph is unavailable for this run.',
          code: 'STAGE_NOT_FOUND',
        });
        return;
      }

      setSlot(autoKey, { status: 'loading', data: null, message: null, code: null });
      const res = await fetchAutomataFromReference(runId, ref);
      if (res.ok) {
        setSlot(autoKey, { status: 'ready', data: res.data.payload, message: null, code: null });
      } else {
        setSlot(autoKey, {
          status: res.status === 404 ? 'unavailable' : 'error',
          data: null,
          message:
            res.status === 404
              ? 'Automata DFA graph is unavailable for this run.'
              : res.message,
          code: res.code,
        });
      }
    },
    [compileResult, stageCache, setSlot, loadStageForRun],
  );

  const loadSubTabData = useCallback(
    async (subTab: LogsSubTabId, runId: string, force = false): Promise<void> => {
      switch (subTab) {
        case 'telemetry-diagnostics':
          await loadStageForRun(runId, 'telemetry', force);
          break;
        case 'tokens':
          await loadStageForRun(runId, 'tokens', force);
          break;
        case 'ast-ir':
          await Promise.all([
            loadStageForRun(runId, 'ast', force),
            loadStageForRun(runId, 'ir', force),
          ]);
          break;
        case 'automata':
          await loadAutomataLazily(runId, force);
          break;
        case 'generated-code': {
          const val = (await loadStageForRun(
            runId,
            'validator',
            force,
          )) as ValidatorStagePayload | null;
          if (val?.artifactId) {
            await loadArtifactCode(val.artifactId, force);
          }
          break;
        }
        case 'security-analysis':
          await Promise.all([
            loadStageForRun(runId, 'guard', force),
            loadStageForRun(runId, 'audit', force),
          ]);
          break;
        case 'blocklist-bloom':
          await Promise.all([
            loadStageForRun(runId, 'validator', force),
            loadStageForRun(runId, 'constraints', force),
          ]);
          break;
        case 'test-results':
          await loadStageForRun(runId, 'test_suite', force);
          break;
        default:
          break;
      }
    },
    [loadStageForRun, loadAutomataLazily, loadArtifactCode],
  );

  const openLogsSubTab = useCallback(
    (subTab: LogsSubTabId, runIdOverride?: string | null, force = false): void => {
      const targetRunId = runIdOverride !== undefined ? runIdOverride : selectedRunId;
      setActiveLogsSubTab(subTab);
      setActiveTab('logs');
      void loadRunsList();
      if (targetRunId) {
        setSelectedRunId(targetRunId);
        void loadSubTabData(subTab, targetRunId, force);
      }
    },
    [selectedRunId, loadRunsList, loadSubTabData],
  );

  async function handleCompile(approvedRepair?: 'A' | 'B'): Promise<void> {
    if (compiling) {
      return;
    }
    setCompiling(true);
    setCompileRequestError(null);
    setExportStatus(null);
    try {
      const res = await compilePipelinePolicy({
        name: policyName,
        dslSource,
        ...(approvedRepair ? { approvedRepair } : {}),
      });
      if (!res.ok) {
        setCompileRequestError(res.message);
        await refreshPolicies();
        return;
      }
      setCompileResult(res.data);
      setSelectedRunId(res.data.runId);
      setEvaluateError(null);
      await refreshPolicies();
    } finally {
      setCompiling(false);
    }
  }

  async function handleEvaluatePassword(runId: string, candidatePassword: string): Promise<void> {
    if (evaluating) {
      return;
    }
    setEvaluating(true);
    setEvaluateError(null);
    try {
      const res = await evaluatePipelinePassword({ runId, password: candidatePassword });
      if (!res.ok) {
        setEvaluateError({
          status: res.status,
          code: res.code,
          message: res.message,
          retryAfterSeconds: res.retryAfterSeconds,
        });
        return;
      }
      setEvaluateResult(res.data);
    } catch {
      setEvaluateError({
        status: null,
        code: 'NETWORK_ERROR',
        message: 'Unable to reach password evaluation service.',
        retryAfterSeconds: null,
      });
    } finally {
      setEvaluating(false);
    }
  }

  async function handleRunTestSuite(runId: string, suite: TestSuiteKind): Promise<void> {
    if (testSuiteRunning) {
      return;
    }
    setTestSuiteRunning(true);
    setTestSuiteError(null);
    try {
      const res = await executePipelineTestSuite({ runId, suite });
      if (!res.ok) {
        setTestSuiteError(res.message);
        return;
      }
      setSlot(`${runId}:test_suite`, {
        status: 'ready',
        data: res.data,
        message: null,
        code: null,
      });
    } finally {
      setTestSuiteRunning(false);
    }
  }

  async function handleRunAttackSimulation(runId: string): Promise<void> {
    if (attackSimRunning) {
      return;
    }
    setAttackSimRunning(true);
    setAttackSimError(null);
    try {
      const res = await executeAttackSimulation({ runId });
      if (!res.ok) {
        setAttackSimError(res.message);
        return;
      }
      setSlot(`${runId}:attacks`, {
        status: 'ready',
        data: res.data,
        message: null,
        code: null,
      });
    } finally {
      setAttackSimRunning(false);
    }
  }

  const loadBenchmarkResults = useCallback(
    async (jobId: string, statusFilter: BenchmarkResultStatus | null): Promise<void> => {
      setBenchmarkResultsLoading(true);
      setBenchmarkStatusFilter(statusFilter);
      try {
        const res = await fetchBenchmarkJobResults(jobId, statusFilter);
        if (res.ok) {
          setBenchmarkResults([...res.data.results]);
        } else {
          setBenchmarkError(res.message);
        }
      } finally {
        setBenchmarkResultsLoading(false);
      }
    },
    [],
  );

  const loadBenchmarkJobsList = useCallback(async (): Promise<void> => {
    setBenchmarkJobsLoading(true);
    setBenchmarkError(null);
    try {
      const res = await listBenchmarkJobs(10);
      if (!res.ok) {
        setBenchmarkError(res.message);
        return;
      }
      const nextJobs = [...res.data.jobs];
      setBenchmarkJobs(nextJobs);
      const nextSelected =
        nextJobs.find((j) => j.jobId === selectedBenchmarkJobId) ?? nextJobs[0] ?? null;
      setSelectedBenchmarkJobId(nextSelected?.jobId ?? null);
      if (nextSelected && !isActiveBenchmarkStatus(nextSelected.status)) {
        await loadBenchmarkResults(nextSelected.jobId, benchmarkStatusFilter);
      }
    } finally {
      setBenchmarkJobsLoading(false);
    }
  }, [selectedBenchmarkJobId, benchmarkStatusFilter, loadBenchmarkResults]);

  const handleBenchmarkJobPolled = useCallback((updatedJob: BenchmarkJobDto): void => {
    setBenchmarkJobs((prev) => {
      const idx = prev.findIndex((j) => j.jobId === updatedJob.jobId);
      if (idx === -1) {
        return [updatedJob, ...prev];
      }
      const copy = [...prev];
      copy[idx] = updatedJob;
      return copy;
    });
  }, []);

  async function handleStartBenchmarkJob(): Promise<void> {
    if (benchmarkActionBusy) {
      return;
    }
    setBenchmarkActionBusy(true);
    setBenchmarkError(null);
    try {
      const res = await startBenchmarkJob();
      if (!res.ok) {
        setBenchmarkError(res.message);
        return;
      }
      const newJobId = res.data.jobId;
      setSelectedBenchmarkJobId(newJobId);
      setBenchmarkResults([]);
      const detail = await fetchBenchmarkJob(newJobId);
      if (detail.ok) {
        handleBenchmarkJobPolled(detail.data.job);
      }
      const listRes = await listBenchmarkJobs(10);
      if (listRes.ok) {
        setBenchmarkJobs([...listRes.data.jobs]);
      }
    } finally {
      setBenchmarkActionBusy(false);
    }
  }

  async function handleSelectBenchmarkJob(jobId: string): Promise<void> {
    setSelectedBenchmarkJobId(jobId);
    setBenchmarkError(null);
    const detail = await fetchBenchmarkJob(jobId);
    if (detail.ok) {
      handleBenchmarkJobPolled(detail.data.job);
      if (!isActiveBenchmarkStatus(detail.data.job.status)) {
        await loadBenchmarkResults(jobId, benchmarkStatusFilter);
      } else {
        setBenchmarkResults([]);
      }
    }
  }

  async function handleCancelBenchmarkJob(jobId: string): Promise<void> {
    if (benchmarkActionBusy) {
      return;
    }
    setBenchmarkActionBusy(true);
    setBenchmarkError(null);
    try {
      const res = await cancelBenchmarkJob(jobId);
      if (!res.ok) {
        setBenchmarkError(res.message);
        return;
      }
      handleBenchmarkJobPolled(res.data.job);
      await loadBenchmarkResults(jobId, benchmarkStatusFilter);
    } finally {
      setBenchmarkActionBusy(false);
    }
  }

  async function handleDeleteBenchmarkJob(jobId: string): Promise<void> {
    if (benchmarkActionBusy) {
      return;
    }
    setBenchmarkActionBusy(true);
    setBenchmarkError(null);
    try {
      const res = await deleteBenchmarkJob(jobId);
      if (!res.ok) {
        setBenchmarkError(res.message);
        return;
      }
      setBenchmarkJobs((prev) => prev.filter((j) => j.jobId !== jobId));
      setSelectedBenchmarkJobId(null);
      setBenchmarkResults([]);
      await loadBenchmarkJobsList();
    } finally {
      setBenchmarkActionBusy(false);
    }
  }

  async function handleExportValidator(artifactId: string): Promise<void> {
    if (exportBusy) {
      return;
    }
    setExportBusy(true);
    setExportStatus(null);
    try {
      const res = await fetch(
        `/compiler/api/artifacts/${encodeURIComponent(artifactId)}/export-link`,
        {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        },
      );

      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as {
          error?: { code?: string; message?: string };
        } | null;
        const needsStepUp = res.status === 403 && err?.error?.code === 'STEP_UP_REQUIRED';
        setExportStatus({
          tone: needsStepUp ? 'warning' : 'error',
          text: err?.error?.message ?? 'Export authorization failed.',
          showStepUpLink: needsStepUp,
        });
        return;
      }

      const json = (await res.json()) as { downloadUrl: string; expiresAt: string };
      setExportStatus({
        tone: 'success',
        text: `Time-limited export authorized (expires ${json.expiresAt}). Starting private download…`,
      });
      window.location.assign(json.downloadUrl);
    } catch {
      setExportStatus({
        tone: 'error',
        text: 'Unable to issue protected artifact export link.',
      });
    } finally {
      setExportBusy(false);
    }
  }

  const getRunSlot = <T,>(stage: PipelineStageName): StageSlotState<T> =>
    selectedRunId
      ? ((stageCache[`${selectedRunId}:${stage}`] as StageSlotState<T> | undefined) ?? getIdleSlot<T>())
      : getIdleSlot<T>();

  const selectedBenchmarkJob =
    benchmarkJobs.find((j) => j.jobId === selectedBenchmarkJobId) ?? null;

  const irSlot = getRunSlot<IrStagePayload>('ir');
  const automataRef: AutomataReference | null =
    (selectedRunId && compileResult?.runId === selectedRunId
      ? compileResult.stages.ir?.automata
      : null) ??
    irSlot.data?.automata ??
    null;

  const validatorSlot = getRunSlot<ValidatorStagePayload>('validator');
  const activeArtifactId = validatorSlot.data?.artifactId;
  const activeCodeSlot = activeArtifactId
    ? (codeCache[activeArtifactId] ??
      getIdleSlot<{ readonly code: string; readonly sha256Hex: string | null }>())
    : getIdleSlot<{ readonly code: string; readonly sha256Hex: string | null }>();

  return (
    <main className="workspace-container workspace-main">
      <section className="card">
        <span className="eyebrow">Server-Protected Compiler Workspace</span>
        <h1 id="main-content" tabIndex={-1}>
          Password Policy Compiler &amp; Private Validator Artifacts
        </h1>
        <p>
          Policy compilation runs strictly server-side behind opaque session validation and per-user
          ownership isolation. Export of generated validators requires fresh passkey verification.
        </p>
        <p className="hint">
          Fresh passkey export status:{' '}
          <span className="pill">
            {recentPasskeyVerified
              ? 'Verified recently (exports unlocked)'
              : 'Re-verification needed for exports'}
          </span>
        </p>

        {exportStatus ? (
          <div
            className={`banner banner-${exportStatus.tone}`}
            role={exportStatus.tone === 'error' ? 'alert' : 'status'}
          >
            <p>{exportStatus.text}</p>
            {exportStatus.showStepUpLink ? (
              <p>
                <a href="/auth/account" className="btn btn-primary">
                  Verify passkey on Account Security
                </a>
              </p>
            ) : null}
          </div>
        ) : null}

        <div className="tabs-bar" role="tablist" aria-label="Compiler Studio Sections">
          {WORKSPACE_TABS.map((tab) => {
            const isSelected = tab.id === activeTab;
            return (
              <button
                key={tab.id}
                id={`tab-${tab.id}`}
                type="button"
                role="tab"
                aria-selected={isSelected}
                aria-controls={`panel-${tab.id}`}
                className={`tab-btn${isSelected ? ' tab-btn-active' : ''}`}
                onClick={() => {
                  if (tab.id === 'logs') {
                    openLogsSubTab(activeLogsSubTab);
                  } else if (tab.id === 'password-test') {
                    setActiveTab('password-test');
                    void loadRunsList();
                  } else if (tab.id === 'benchmark') {
                    setActiveTab('benchmark');
                    void loadBenchmarkJobsList();
                  } else if (tab.id === 'attack-sim') {
                    setActiveTab('attack-sim');
                    void loadRunsList();
                    if (selectedRunId) {
                      void loadStageForRun(selectedRunId, 'attacks', false);
                    }
                  } else {
                    setActiveTab(tab.id);
                  }
                }}
              >
                <span>{tab.label}</span>
                {!tab.active ? <span className="badge-placeholder">Soon</span> : null}
              </button>
            );
          })}
        </div>
      </section>

      {activeTab === 'compiler' ? (
        <CompilerTabPanel
          policyName={policyName}
          dslSource={dslSource}
          compiling={compiling}
          requestError={compileRequestError}
          result={compileResult}
          exportBusy={exportBusy}
          onPolicyNameChange={setPolicyName}
          onDslSourceChange={setDslSource}
          onResetSample={() => setDslSource(DEFAULT_DSL2_SAMPLE)}
          onCompile={handleCompile}
          onOpenTelemetry={(runId) => {
            openLogsSubTab('telemetry-diagnostics', runId);
          }}
          onExportArtifact={handleExportValidator}
        />
      ) : activeTab === 'password-test' ? (
        <PasswordTestTabPanel
          selectedRunId={selectedRunId}
          availableRuns={recentRuns}
          runsLoading={runsLoading}
          runsError={runsError}
          evaluating={evaluating}
          requestError={evaluateError}
          result={evaluateResult}
          onSelectRun={(runId) => {
            setSelectedRunId(runId);
            setEvaluateError(null);
            setEvaluateResult((prev) => (prev?.runId === runId ? prev : null));
          }}
          onRefreshRuns={loadRunsList}
          onEvaluate={handleEvaluatePassword}
          onGoToCompiler={() => setActiveTab('compiler')}
        />
      ) : activeTab === 'logs' ? (
        <LogsTabPanel
          activeSubTab={activeLogsSubTab}
          selectedRunId={selectedRunId}
          selectedRunSummary={
            (selectedRunId ? recentRuns.find((r) => r.runId === selectedRunId) : null) ??
            (selectedRunId && compileResult?.runId === selectedRunId
              ? {
                  runId: compileResult.runId,
                  policyName,
                  policyId: compileResult.policyId ?? null,
                  artifactId: compileResult.artifact?.id ?? null,
                  ok: compileResult.ok,
                  blockedAt: compileResult.blockedAt ?? null,
                  hitlRequired: compileResult.hitlRequired,
                  durationsMs: compileResult.durationsMs,
                  createdAt: new Date().toISOString(),
                }
              : null)
          }
          recentRuns={recentRuns}
          runsLoading={runsLoading}
          telemetryState={getRunSlot<readonly PipelineTelemetryItem[]>('telemetry')}
          tokensState={getRunSlot<TokensStagePayload>('tokens')}
          astState={getRunSlot<AstStagePayload>('ast')}
          irState={irSlot}
          automataRef={automataRef}
          automataState={getRunSlot<AutomataStagePayload>('automata')}
          validatorState={validatorSlot}
          guardState={getRunSlot<GuardStageResult>('guard')}
          auditState={getRunSlot<AuditStagePayload>('audit')}
          constraintsState={getRunSlot<ConstraintsStageResult>('constraints')}
          latestEvaluate={evaluateResult}
          testSuiteState={getRunSlot<TestSuiteStagePayload>('test_suite')}
          selectedTestSuite={selectedTestSuite}
          testSuiteRunning={testSuiteRunning}
          testSuiteError={testSuiteError}
          codeState={activeCodeSlot}
          exportBusy={exportBusy}
          onSelectSubTab={(subTabId) => {
            openLogsSubTab(subTabId);
          }}
          onSelectRunId={(runId) => {
            setSelectedRunId(runId);
            void loadSubTabData(activeLogsSubTab, runId);
          }}
          onRefreshActiveSubTab={() =>
            selectedRunId ? loadSubTabData(activeLogsSubTab, selectedRunId, true) : Promise.resolve()
          }
          onRetryStage={(stage) =>
            selectedRunId ? loadStageForRun(selectedRunId, stage, true) : Promise.resolve()
          }
          onSelectTestSuite={(suite) => {
            setSelectedTestSuite(suite);
            setTestSuiteError(null);
          }}
          onRunTestSuite={handleRunTestSuite}
          onLoadArtifactCode={(artifactId) => {
            void loadArtifactCode(artifactId, true);
          }}
          onDownloadArtifact={(artifactId) => {
            void handleExportValidator(artifactId);
          }}
        />
      ) : activeTab === 'benchmark' ? (
        <BenchmarkTabPanel
          jobs={benchmarkJobs}
          jobsLoading={benchmarkJobsLoading}
          selectedJobId={selectedBenchmarkJobId}
          selectedJob={selectedBenchmarkJob}
          results={benchmarkResults}
          resultsLoading={benchmarkResultsLoading}
          statusFilter={benchmarkStatusFilter}
          actionBusy={benchmarkActionBusy}
          errorMessage={benchmarkError}
          onRefreshJobs={loadBenchmarkJobsList}
          onStartJob={handleStartBenchmarkJob}
          onSelectJob={(jobId) => {
            void handleSelectBenchmarkJob(jobId);
          }}
          onJobPolled={handleBenchmarkJobPolled}
          onLoadResults={loadBenchmarkResults}
          onCancelJob={handleCancelBenchmarkJob}
          onDeleteJob={handleDeleteBenchmarkJob}
        />
      ) : (
        <AttackSimulatorTabPanel
          selectedRunId={selectedRunId}
          availableRuns={recentRuns}
          runsLoading={runsLoading}
          stageState={getRunSlot<AttackSimStagePayload>('attacks')}
          running={attackSimRunning}
          runError={attackSimError}
          onSelectRun={(runId) => {
            setSelectedRunId(runId);
            setAttackSimError(null);
            void loadStageForRun(runId, 'attacks', false);
          }}
          onRefreshRuns={loadRunsList}
          onRunSimulation={handleRunAttackSimulation}
          onGoToCompiler={() => setActiveTab('compiler')}
        />
      )}

      <RunHistorySection
        runs={recentRuns}
        nextCursor={runsNextCursor}
        hasLoadedOnce={runsHasLoaded}
        loading={runsLoading}
        loadingMore={runsLoadingMore}
        selectedRunId={selectedRunId}
        openingRunId={openingRunId}
        deletingRunId={deletingRunId}
        errorMessage={runsError}
        onRefresh={loadRunsList}
        onLoadMore={loadMoreRuns}
        onOpenRun={handleOpenRun}
        onDeleteRun={handleDeleteRun}
      />

      <section className="card">
        <h2>Your Saved Policies &amp; Private Validator Artifacts</h2>
        <p>Only resources owned by your authenticated account ID are visible here.</p>
        {policies.length === 0 ? (
          <p>No compiled policies saved for your account yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Policy name</th>
                  <th scope="col">Compiled IR summary</th>
                  <th scope="col">Created</th>
                  <th scope="col">Sensitive export</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((pol) => (
                  <tr key={pol.id}>
                    <td>
                      <strong>{pol.name}</strong>
                    </td>
                    <td>
                      <code>{pol.rulesSummaryJson}</code>
                    </td>
                    <td>
                      <code>{pol.createdAt}</code>
                    </td>
                    <td>
                      {pol.artifactId ? (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={exportBusy}
                          onClick={() => void handleExportValidator(pol.artifactId!)}
                        >
                          Download C++ validator
                        </button>
                      ) : (
                        'None'
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2>Recent Workspace Audit Events</h2>
        {auditEvents.length === 0 ? (
          <p>No compiler audit events recorded yet.</p>
        ) : (
          <ul>
            {auditEvents.map((evt) => (
              <li key={evt.id}>
                <code>{evt.eventType}</code> &mdash; <span className="pill">{evt.outcome}</span>{' '}
                {evt.reasonCode ? <code>{evt.reasonCode}</code> : null} (
                <code>{evt.createdAt}</code>)
              </li>
            ))}
          </ul>
        )}
      </section>
    </main>
  );
}
