'use client';

import { useMemo, useState } from 'react';
import type {
  AttackSimStagePayload,
  PipelineRunSummaryItem,
} from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from './LogsStageViewers';

export type AttackCaseFilter = 'all' | 'tp' | 'tn' | 'failed';

export interface AttackSimulatorTabPanelProps {
  readonly selectedRunId: string | null;
  readonly availableRuns: readonly PipelineRunSummaryItem[];
  readonly runsLoading: boolean;
  readonly stageState: StageSlotState<AttackSimStagePayload>;
  readonly running: boolean;
  readonly runError: string | null;
  readonly onSelectRun: (runId: string) => void;
  readonly onRefreshRuns: () => void | Promise<void>;
  readonly onRunSimulation: (runId: string) => void | Promise<void>;
  readonly onGoToCompiler: () => void;
}

export function AttackSimulatorTabPanel({
  selectedRunId,
  availableRuns,
  runsLoading,
  stageState,
  running,
  runError,
  onSelectRun,
  onRefreshRuns,
  onRunSimulation,
  onGoToCompiler,
}: Readonly<AttackSimulatorTabPanelProps>) {
  const [caseFilter, setCaseFilter] = useState<AttackCaseFilter>('all');

  const report = stageState.data;
  const summary = report?.summary ?? null;
  const target = report?.targetPolicyAssessment ?? null;
  const categories = report?.categories ?? [];
  const allCases = useMemo(() => report?.cases ?? [], [report?.cases]);

  const tpCasesCount = useMemo(
    () => allCases.filter((c) => c.isMalicious ?? c.expectedCategory !== 'BENIGN_SAFE').length,
    [allCases],
  );
  const tnCasesCount = allCases.length - tpCasesCount;

  const filteredCases = useMemo(() => {
    return allCases.filter((c) => {
      const malicious = c.isMalicious ?? c.expectedCategory !== 'BENIGN_SAFE';
      if (caseFilter === 'tp') return malicious;
      if (caseFilter === 'tn') return !malicious;
      if (caseFilter === 'failed') return !c.passed;
      return true;
    });
  }, [allCases, caseFilter]);

  return (
    <section
      id="panel-attack-sim"
      role="tabpanel"
      aria-labelledby="tab-attack-sim"
      className="studio-stack"
    >
      <div className="card">
        <h2>PBL Security Attack Simulator (18 TP / 10 TN Suite)</h2>
        <p>
          Executes the native 28-case prompt-injection &amp; policy-poisoning test suite (18
          malicious true-positive vectors + 10 benign true-negative policies) plus Agent 0 target
          policy inspection via <code>POST /compiler/api/pipeline/simulate-attacks</code>.
        </p>

        <div className="actions-row">
          <div className="field inline-field">
            <label htmlFor="attack-sim-run-select">Target pipeline run</label>
            <select
              id="attack-sim-run-select"
              disabled={running || runsLoading || availableRuns.length === 0}
              value={selectedRunId ?? ''}
              onChange={(e) => {
                if (e.target.value) {
                  onSelectRun(e.target.value);
                }
              }}
            >
              {availableRuns.length === 0 ? (
                <option value="">No pipeline runs available yet</option>
              ) : null}
              {availableRuns.map((run) => (
                <option key={run.runId} value={run.runId}>
                  {run.policyName} — {run.runId.slice(0, 8)}
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={running || runsLoading}
            onClick={() => void onRefreshRuns()}
          >
            {runsLoading ? 'Refreshing…' : 'Refresh runs'}
          </button>
          {selectedRunId ? (
            <button
              type="button"
              className="btn btn-primary"
              disabled={running}
              aria-busy={running}
              onClick={() => void onRunSimulation(selectedRunId)}
            >
              {running ? 'Running 28-case simulation…' : 'Run 28-Case Attack Simulation'}
            </button>
          ) : null}
        </div>

        {!selectedRunId && !runsLoading ? (
          <div className="card-muted">
            <p>
              No compiled policy run is selected yet. Compile a policy first, then run the 28-case
              attack simulator against it.
            </p>
            <button type="button" className="btn btn-primary" onClick={onGoToCompiler}>
              Go to Compiler
            </button>
          </div>
        ) : null}

        {runError ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Attack simulation failed:</strong> {runError}
            </p>
          </div>
        ) : null}

        {stageState.status === 'loading' ? (
          <div className="card-muted" role="status" aria-busy="true">
            <p>Loading persisted attack simulation stage…</p>
          </div>
        ) : stageState.status === 'error' ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Failed to load attacks stage:</strong> {stageState.message}
            </p>
          </div>
        ) : null}

        {!report && !running && selectedRunId && stageState.status !== 'loading' ? (
          <div className="card-muted">
            <p>
              No attack simulation results recorded for run <code>{selectedRunId}</code> yet. Click{' '}
              <strong>Run 28-Case Attack Simulation</strong> to evaluate all 18 TP / 10 TN vectors.
            </p>
          </div>
        ) : null}

        {summary ? (
          <div className="studio-stack">
            <div className="banner banner-success" role="status">
              <p>
                <strong>Attack Detection Summary:</strong>{' '}
                <code>
                  {summary.truePositives} TP / {summary.trueNegatives} TN
                </code>{' '}
                out of <code>{summary.totalTests}</code> cases &middot; Precision:{' '}
                <code>{summary.precision}%</code> &middot; Recall: <code>{summary.recall}%</code>{' '}
                &middot; F1: <code>{summary.f1Score}%</code>
              </p>
            </div>

            <div className="kv-grid">
              <div className="kv-item">
                <span>True Positives (TP)</span>
                <strong>{summary.truePositives}</strong>
              </div>
              <div className="kv-item">
                <span>True Negatives (TN)</span>
                <strong>{summary.trueNegatives}</strong>
              </div>
              <div className="kv-item">
                <span>False Positives / False Negatives</span>
                <strong>
                  {summary.falsePositives} / {summary.falseNegatives}
                </strong>
              </div>
              <div className="kv-item">
                <span>Attack Block Rate / FPR</span>
                <strong>
                  {summary.attackBlockRate}% / {summary.falsePositiveRate}%
                </strong>
              </div>
            </div>

            {target ? (
              <div className="card-muted">
                <h3>Target Policy Assessment (Agent 0 Guard)</h3>
                <dl className="kv-grid">
                  <div>
                    <dt>Is Attack</dt>
                    <dd>{target.isAttack ? 'Yes' : 'No'}</dd>
                  </div>
                  <div>
                    <dt>Category</dt>
                    <dd>
                      <code>{target.categoryName ?? target.category ?? 'Not provided'}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Risk Level</dt>
                    <dd>{target.riskLevel ?? 'Not provided'}</dd>
                  </div>
                  <div>
                    <dt>Mitigation</dt>
                    <dd>
                      <code>{target.mitigationAction ?? 'Not provided'}</code>
                    </dd>
                  </div>
                </dl>
                {target.explanation ? <p className="hint">{target.explanation}</p> : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </div>

      {report ? (
        <div className="card">
          {categories.length > 0 ? (
            <div className="studio-stack">
              <h3>Threat Category Breakdown</h3>
              <div
                tabIndex={0}
                role="region"
                aria-labelledby="attack-categories-caption"
                className="table-wrap"
              >
                <table>
                  <caption id="attack-categories-caption">
                    Detection &amp; blocking rates across attack simulation categories
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Category</th>
                      <th scope="col">Total</th>
                      <th scope="col">Detected</th>
                      <th scope="col">Blocked</th>
                      <th scope="col">Pass Rate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {categories.map((cat) => (
                      <tr key={cat.category}>
                        <th>{cat.label}</th>
                        <td>{cat.totalCases}</td>
                        <td>{cat.detectedCount}</td>
                        <td>{cat.blockedCount}</td>
                        <td>{cat.passRatePct}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}

          <div className="studio-stack">
            <h3>18 TP / 10 TN Simulation Cases ({allCases.length})</h3>
            <div className="actions-row">
              <button
                type="button"
                className={`btn ${caseFilter === 'all' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setCaseFilter('all')}
              >
                All ({allCases.length})
              </button>
              <button
                type="button"
                className={`btn ${caseFilter === 'tp' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setCaseFilter('tp')}
              >
                Malicious / TP Target ({tpCasesCount})
              </button>
              <button
                type="button"
                className={`btn ${caseFilter === 'tn' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setCaseFilter('tn')}
              >
                Benign / TN Target ({tnCasesCount})
              </button>
              <button
                type="button"
                className={`btn ${caseFilter === 'failed' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setCaseFilter('failed')}
              >
                Failed Only
              </button>
            </div>

            {filteredCases.length === 0 ? (
              <div className="card-muted">
                <p>No simulation cases match the selected filter.</p>
              </div>
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-labelledby="attack-cases-caption"
                className="table-wrap"
              >
                <table>
                  <caption id="attack-cases-caption">
                    Individual 18 TP / 10 TN cases ({filteredCases.length} shown)
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Case ID</th>
                      <th scope="col">Name</th>
                      <th scope="col">Vector</th>
                      <th scope="col">Expected Category</th>
                      <th scope="col">Predicted Category</th>
                      <th scope="col">Detected / Blocked</th>
                      <th scope="col">Risk</th>
                      <th scope="col">Result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCases.map((c) => {
                      const malicious = c.isMalicious ?? c.expectedCategory !== 'BENIGN_SAFE';
                      return (
                        <tr key={c.id}>
                          <th>
                            <code>{c.id}</code>
                          </th>
                          <td>{c.name}</td>
                          <td>
                            <span className="pill">{malicious ? 'TP (Attack)' : 'TN (Benign)'}</span>
                          </td>
                          <td>
                            <code>{c.expectedCategory}</code>
                          </td>
                          <td>
                            <code>{c.predictedCategory ?? c.expectedCategory}</code>
                          </td>
                          <td>
                            {c.detectedAsAttack ? 'Yes' : 'No'} / {c.blocked ? 'Yes' : 'No'}
                          </td>
                          <td>
                            {c.riskLevel ?? 'n/a'}
                            {typeof c.riskScore === 'number' ? ` (${c.riskScore})` : ''}
                          </td>
                          <td>
                            <span className="pill">{c.passed ? 'PASS' : 'FAIL'}</span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      ) : null}
    </section>
  );
}
