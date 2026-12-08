'use client';

import {
  type AstStagePayload,
  type AuditStagePayload,
  type AutomataReference,
  type AutomataStagePayload,
  type ConstraintsStageResult,
  type GuardStageResult,
  type IrStagePayload,
  LOGS_SUB_TABS,
  type LogsSubTabId,
  type PipelineEvaluateResponse,
  type PipelineRunSummaryItem,
  type PipelineTelemetryItem,
  type TestSuiteKind,
  type TestSuiteStagePayload,
  type TokensStagePayload,
  type ValidatorStagePayload,
} from '@/lib/compiler/pipeline-client';
import { AstIrSubPanel } from './logs/AstIrSubPanel';
import { AutomataSubPanel } from './logs/AutomataSubPanel';
import { BlocklistBloomSubPanel } from './logs/BlocklistBloomSubPanel';
import { GeneratedCodeSubPanel } from './logs/GeneratedCodeSubPanel';
import { SecuritySubPanel } from './logs/SecuritySubPanel';
import { TelemetrySubPanel } from './logs/TelemetrySubPanel';
import { TestResultsSubPanel } from './logs/TestResultsSubPanel';
import { TokensSubPanel } from './logs/TokensSubPanel';
import { type StageSlotState } from './LogsStageViewers';

export interface LogsTabPanelProps {
  readonly activeSubTab: LogsSubTabId;
  readonly selectedRunId: string | null;
  readonly selectedRunSummary?: PipelineRunSummaryItem | null | undefined;
  readonly recentRuns: readonly PipelineRunSummaryItem[];
  readonly runsLoading: boolean;
  readonly telemetryState: StageSlotState<readonly PipelineTelemetryItem[]>;
  readonly tokensState: StageSlotState<TokensStagePayload>;
  readonly astState: StageSlotState<AstStagePayload>;
  readonly irState: StageSlotState<IrStagePayload>;
  readonly automataRef: AutomataReference | null;
  readonly automataState: StageSlotState<AutomataStagePayload>;
  readonly validatorState: StageSlotState<ValidatorStagePayload>;
  readonly guardState: StageSlotState<GuardStageResult>;
  readonly auditState: StageSlotState<AuditStagePayload>;
  readonly constraintsState: StageSlotState<ConstraintsStageResult>;
  readonly latestEvaluate: PipelineEvaluateResponse | null;
  readonly testSuiteState: StageSlotState<TestSuiteStagePayload>;
  readonly selectedTestSuite: TestSuiteKind;
  readonly testSuiteRunning: boolean;
  readonly testSuiteError: string | null;
  readonly codeState: StageSlotState<{ readonly code: string; readonly sha256Hex: string | null }>;
  readonly exportBusy: boolean;
  readonly onSelectSubTab: (subTabId: LogsSubTabId) => void;
  readonly onSelectRunId: (runId: string) => void;
  readonly onRefreshActiveSubTab: () => void | Promise<void>;
  readonly onRetryStage?: ((stage: 'ast' | 'ir') => void | Promise<unknown>) | undefined;
  readonly onSelectTestSuite: (suite: TestSuiteKind) => void;
  readonly onRunTestSuite: (runId: string, suite: TestSuiteKind) => void | Promise<void>;
  readonly onLoadArtifactCode: (artifactId: string) => void;
  readonly onDownloadArtifact: (artifactId: string) => void;
}

export function LogsTabPanel({
  activeSubTab,
  selectedRunId,
  selectedRunSummary,
  recentRuns,
  runsLoading,
  telemetryState,
  tokensState,
  astState,
  irState,
  automataRef,
  automataState,
  validatorState,
  guardState,
  auditState,
  constraintsState,
  latestEvaluate,
  testSuiteState,
  selectedTestSuite,
  testSuiteRunning,
  testSuiteError,
  codeState,
  exportBusy,
  onSelectSubTab,
  onSelectRunId,
  onRefreshActiveSubTab,
  onRetryStage,
  onSelectTestSuite,
  onRunTestSuite,
  onLoadArtifactCode,
  onDownloadArtifact,
}: Readonly<LogsTabPanelProps>) {
  const activeDef = LOGS_SUB_TABS.find((t) => t.id === activeSubTab) ?? LOGS_SUB_TABS[0]!;
  const resolvedSelectedRun =
    selectedRunSummary ??
    (selectedRunId ? (recentRuns.find((r) => r.runId === selectedRunId) ?? null) : null);
  const activeLoading =
    (activeSubTab === 'telemetry-diagnostics' && telemetryState.status === 'loading') ||
    (activeSubTab === 'tokens' && tokensState.status === 'loading') ||
    (activeSubTab === 'ast-ir' && (astState.status === 'loading' || irState.status === 'loading')) ||
    (activeSubTab === 'automata' && automataState.status === 'loading') ||
    (activeSubTab === 'generated-code' &&
      (validatorState.status === 'loading' || codeState.status === 'loading')) ||
    (activeSubTab === 'security-analysis' &&
      (guardState.status === 'loading' || auditState.status === 'loading')) ||
    (activeSubTab === 'blocklist-bloom' &&
      (validatorState.status === 'loading' || constraintsState.status === 'loading')) ||
    (activeSubTab === 'test-results' && (testSuiteState.status === 'loading' || testSuiteRunning));

  return (
    <section id="panel-logs" role="tabpanel" aria-labelledby="tab-logs" className="card">
      <h2>Compiler Logs &amp; Inspection</h2>
      <p>
        Lazy-loaded per-stage compiler artifacts and telemetry from PostgreSQL (
        <code>GET /compiler/api/pipeline/runs/:id/stages/:stage</code>).
      </p>

      <div className="subtabs-bar" role="tablist" aria-label="Logs Sub-Tabs">
        {LOGS_SUB_TABS.map((subTab) => {
          const isSelected = subTab.id === activeSubTab;
          return (
            <button
              key={subTab.id}
              id={`subtab-${subTab.id}`}
              type="button"
              role="tab"
              aria-selected={isSelected}
              aria-controls={`subpanel-${subTab.id}`}
              className={`subtab-btn${isSelected ? ' subtab-btn-active' : ''}`}
              onClick={() => onSelectSubTab(subTab.id)}
            >
              <span>{subTab.label}</span>
              {!subTab.active ? <span className="badge-placeholder">Soon</span> : null}
            </button>
          );
        })}
      </div>

      {activeDef.active ? (
        <div className="actions-row" style={{ marginBlockEnd: '1rem' }}>
          <div className="field inline-field">
            <label htmlFor="telemetry-run-select">Pipeline run</label>
            <select
              id="telemetry-run-select"
              value={selectedRunId ?? ''}
              disabled={runsLoading || activeLoading}
              onChange={(e) => {
                if (e.target.value) {
                  onSelectRunId(e.target.value);
                }
              }}
            >
              <option value="">
                {runsLoading ? 'Loading recent runs…' : 'Select a pipeline run…'}
              </option>
              {selectedRunId && !recentRuns.some((r) => r.runId === selectedRunId) ? (
                <option value={selectedRunId}>{selectedRunId} (Current session)</option>
              ) : null}
              {recentRuns.map((run) => (
                <option key={run.runId} value={run.runId}>
                  {run.policyName} —{' '}
                  {run.ok ? 'PASS' : run.hitlRequired ? 'HITL' : `BLOCK (${run.blockedAt ?? 'unknown'})`}{' '}
                  ({run.runId.slice(0, 8)})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={!selectedRunId || activeLoading}
            aria-busy={activeLoading}
            onClick={() => void onRefreshActiveSubTab()}
          >
            {activeLoading ? 'Loading stage…' : `Refresh ${activeDef.label}`}
          </button>
        </div>
      ) : null}

      {activeSubTab === 'telemetry-diagnostics' ? (
        <div
          id="subpanel-telemetry-diagnostics"
          role="tabpanel"
          aria-labelledby="subtab-telemetry-diagnostics"
        >
          <TelemetrySubPanel
            selectedRunId={selectedRunId}
            selectedRun={resolvedSelectedRun}
            telemetryState={telemetryState}
            onRetry={() => void onRefreshActiveSubTab()}
          />
        </div>
      ) : activeSubTab === 'tokens' ? (
        <div id="subpanel-tokens" role="tabpanel" aria-labelledby="subtab-tokens">
          <TokensSubPanel
            selectedRunId={selectedRunId}
            state={tokensState}
            onRetry={() => void onRefreshActiveSubTab()}
          />
        </div>
      ) : activeSubTab === 'ast-ir' ? (
        <div id="subpanel-ast-ir" role="tabpanel" aria-labelledby="subtab-ast-ir">
          <AstIrSubPanel
            selectedRunId={selectedRunId}
            astState={astState}
            irState={irState}
            onRetryAst={() =>
              void (onRetryStage ? onRetryStage('ast') : onRefreshActiveSubTab())
            }
            onRetryIr={() =>
              void (onRetryStage ? onRetryStage('ir') : onRefreshActiveSubTab())
            }
            onOpenAutomata={() => onSelectSubTab('automata')}
          />
        </div>
      ) : activeSubTab === 'automata' ? (
        <div id="subpanel-automata" role="tabpanel" aria-labelledby="subtab-automata">
          <AutomataSubPanel
            selectedRunId={selectedRunId}
            automataRef={automataRef}
            state={automataState}
            onRetry={() => void onRefreshActiveSubTab()}
          />
        </div>
      ) : activeSubTab === 'generated-code' ? (
        <div id="subpanel-generated-code" role="tabpanel" aria-labelledby="subtab-generated-code">
          <GeneratedCodeSubPanel
            selectedRunId={selectedRunId}
            validatorState={validatorState}
            codeState={codeState}
            onRetryValidator={() => void onRefreshActiveSubTab()}
            onLoadCode={onLoadArtifactCode}
            onDownloadArtifact={onDownloadArtifact}
            exportBusy={exportBusy}
          />
        </div>
      ) : activeSubTab === 'security-analysis' ? (
        <div id="subpanel-security-analysis" role="tabpanel" aria-labelledby="subtab-security-analysis">
          <SecuritySubPanel
            selectedRunId={selectedRunId}
            guardState={guardState}
            auditState={auditState}
            latestEvaluate={latestEvaluate}
            onRetry={() => void onRefreshActiveSubTab()}
          />
        </div>
      ) : activeSubTab === 'blocklist-bloom' ? (
        <div id="subpanel-blocklist-bloom" role="tabpanel" aria-labelledby="subtab-blocklist-bloom">
          <BlocklistBloomSubPanel
            selectedRunId={selectedRunId}
            validatorState={validatorState}
            constraintsState={constraintsState}
            latestEvaluate={latestEvaluate}
            onRetry={() => void onRefreshActiveSubTab()}
          />
        </div>
      ) : (
        <div id="subpanel-test-results" role="tabpanel" aria-labelledby="subtab-test-results">
          <TestResultsSubPanel
            selectedRunId={selectedRunId}
            selectedSuite={selectedTestSuite}
            stageState={testSuiteState}
            running={testSuiteRunning}
            runError={testSuiteError}
            onSelectSuite={onSelectTestSuite}
            onRunSuite={onRunTestSuite}
            onRetryStage={() => void onRefreshActiveSubTab()}
          />
        </div>
      )}
    </section>
  );
}
