'use client';

import { type ReactNode, useState } from 'react';
import type {
  AstNodeItem,
  AstStagePayload,
  IrStagePayload,
  TestSuiteKind,
  TestSuiteStagePayload,
} from '@/lib/compiler/pipeline-client';

export interface StageSlotState<T> {
  readonly status: 'idle' | 'loading' | 'ready' | 'unavailable' | 'error';
  readonly data: T | null;
  readonly message: string | null;
  readonly code: string | null;
}

export function StageStateBoundary({
  title,
  selectedRunId,
  state,
  onRetry,
  children,
}: Readonly<{
  title: string;
  selectedRunId: string | null;
  state: StageSlotState<unknown>;
  onRetry: () => void;
  children: ReactNode;
}>) {
  if (!selectedRunId) {
    return (
      <div className="card-muted">
        <p>
          No pipeline run selected yet. Compile a policy in the <strong>Compiler</strong> tab or
          choose a saved run above to load <strong>{title}</strong>.
        </p>
      </div>
    );
  }

  if (state.status === 'idle' || state.status === 'loading') {
    return (
      <div className="card-muted" role="status" aria-busy="true">
        <p>
          Loading {title} for run <code>{selectedRunId}</code>…
        </p>
      </div>
    );
  }

  if (state.status === 'unavailable') {
    return (
      <div className="card-muted">
        <h3>{title} Unavailable</h3>
        <p>
          {state.message ??
            `${title} is unavailable for run ${selectedRunId} (compilation may have halted at an earlier stage).`}
        </p>
      </div>
    );
  }

  if (state.status === 'error') {
    return (
      <div className="banner banner-error" role="alert">
        <p>
          <strong>Unable to load {title}:</strong> {state.message ?? 'Unexpected server error.'}
        </p>
        <div className="actions-row">
          <button type="button" className="btn btn-secondary" onClick={onRetry}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  return <>{children}</>;
}

export { TokensSubPanel } from './logs/TokensSubPanel';

function getAstNodeLeaves(node: AstNodeItem): Array<{ readonly key: string; readonly value: string }> {
  const leaves: Array<{ key: string; value: string }> = [];
  if (node.boundType !== undefined) leaves.push({ key: 'boundType', value: node.boundType });
  if (node.length !== undefined) leaves.push({ key: 'length', value: String(node.length) });
  if (node.charClass !== undefined) leaves.push({ key: 'charClass', value: node.charClass });
  if (node.minCount !== undefined) leaves.push({ key: 'minCount', value: String(node.minCount) });
  if (node.patternType !== undefined) leaves.push({ key: 'patternType', value: node.patternType });
  if (node.threshold !== undefined) leaves.push({ key: 'threshold', value: String(node.threshold) });
  if (node.blacklistedWord !== undefined) {
    leaves.push({ key: 'blacklistedWord', value: `"${node.blacklistedWord}"` });
  }
  if (node.minimumLevel !== undefined) leaves.push({ key: 'minimumLevel', value: node.minimumLevel });
  return leaves;
}

export function AstTreeSubPanel({
  selectedRunId,
  state,
  onRetry,
}: Readonly<{
  selectedRunId: string | null;
  state: StageSlotState<AstStagePayload>;
  onRetry: () => void;
}>) {
  const ast = state.data;

  return (
    <StageStateBoundary
      title="AST"
      selectedRunId={selectedRunId}
      state={state}
      onRetry={onRetry}
    >
      {ast ? (
        <div className="studio-stack">
          <div className="card-muted">
            <strong>Root:</strong> <code>PolicyAST</code> &middot; <strong>Nodes:</strong>{' '}
            <code>{ast.nodeCount}</code> &middot; <strong>Decision:</strong>{' '}
            <span className="pill">{ast.decision ?? (ast.ok ? 'PROCEED' : 'BLOCK')}</span>
          </div>

          {ast.hitlRequired && ast.candidates && ast.candidates.length > 0 ? (
            <div className="banner banner-warning" role="status">
              <p>
                <strong>AST incomplete (HITL required):</strong> Parser paused for human repair
                choice:
              </p>
              <ul className="error-list">
                {ast.candidates.map((cand) => (
                  <li key={cand.id}>
                    <strong>Candidate {cand.id}:</strong> <code>{cand.candidateText}</code> &mdash;{' '}
                    {cand.rationale}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {ast.nodes.length === 0 ? (
            <div className="card-muted">
              <p>AST tree is unavailable (0 constructed nodes).</p>
            </div>
          ) : (
            <ul className="ast-tree" aria-label="Abstract Syntax Tree">
              <li className="ast-root">
                <div className="ast-node-header">
                  <code>PolicyAST</code> <span className="pill">{ast.nodes.length} children</span>
                </div>
                <ul className="ast-children">
                  {ast.nodes.map((node, idx) => {
                    const leaves = getAstNodeLeaves(node);
                    return (
                      <li key={`${node.nodeType}-${node.line}-${idx}`} className="ast-node">
                        <div className="ast-node-header">
                          <span className="pill">{node.nodeType}</span>{' '}
                          <code>{node.repr}</code>{' '}
                          <span className="hint">
                            (Line {node.line}:{node.col})
                          </span>
                        </div>
                        {leaves.length > 0 ? (
                          <ul className="ast-leaves">
                            {leaves.map((leaf) => (
                              <li key={leaf.key}>
                                <span className="hint">{leaf.key}:</span> <code>{leaf.value}</code>
                              </li>
                            ))}
                          </ul>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              </li>
            </ul>
          )}
        </div>
      ) : null}
    </StageStateBoundary>
  );
}

export function IrSubPanel({
  selectedRunId,
  state,
  onRetry,
  onOpenAutomata,
}: Readonly<{
  selectedRunId: string | null;
  state: StageSlotState<IrStagePayload>;
  onRetry: () => void;
  onOpenAutomata: () => void;
}>) {
  const ir = state.data;

  return (
    <StageStateBoundary
      title="IR"
      selectedRunId={selectedRunId}
      state={state}
      onRetry={onRetry}
    >
      {ir ? (
        <div className="studio-stack">
          <div className="card-muted">
            <dl className="kv-grid">
              <div>
                <dt>Decision</dt>
                <dd>
                  <span className="pill">{ir.decision ?? (ir.ok ? 'PROCEED' : 'BLOCK')}</span>
                </dd>
              </div>
              <div>
                <dt>Original &rarr; Optimized Nodes</dt>
                <dd>
                  <code>
                    {ir.originalNodeCount ?? 0} &rarr; {ir.optimizedNodeCount ?? 0}
                  </code>
                </dd>
              </div>
              <div>
                <dt>Semantic Equivalence</dt>
                <dd>{ir.semanticEquivalence ? 'Verified (true)' : 'False'}</dd>
              </div>
            </dl>
          </div>

          <div className="grid-2">
            <div className="card-muted">
              <h3>Length &amp; Character Classes</h3>
              <dl className="kv-grid">
                <div>
                  <dt>Length</dt>
                  <dd>
                    <code>
                      {ir.length?.minLength ?? -1} .. {ir.length?.maxLength ?? -1}
                    </code>
                  </dd>
                </div>
                <div>
                  <dt>Char Minimums</dt>
                  <dd>
                    <code>
                      U={ir.charClass?.minUpper ?? 0} L={ir.charClass?.minLower ?? 0} D=
                      {ir.charClass?.minDigit ?? 0} S={ir.charClass?.minSpecial ?? 0}
                    </code>
                  </dd>
                </div>
              </dl>
            </div>

            <div className="card-muted">
              <h3>Pattern &amp; Security IR</h3>
              <dl className="kv-grid">
                <div>
                  <dt>Patterns</dt>
                  <dd>
                    <code>
                      spaces={ir.pattern?.forbidSpaces ? 'forbid' : 'allow'} seq=
                      {ir.pattern?.sequenceLimit ?? -1} rep={ir.pattern?.repetitionLimit ?? -1}
                    </code>
                  </dd>
                </div>
                <div>
                  <dt>Strength &amp; Blacklist</dt>
                  <dd>
                    <code>{ir.security?.strengthRequirement ?? 'none'}</code>{' '}
                    {ir.security?.blacklist?.length
                      ? `(${ir.security.blacklist.join(', ')})`
                      : '(no blacklist)'}
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          <div className="card-muted">
            <h3>Automata Reference</h3>
            {ir.automata && ir.automata.available ? (
              <div className="studio-stack">
                <dl className="kv-grid">
                  <div>
                    <dt>Fetch URL</dt>
                    <dd>
                      <code>{ir.automata.fetchUrl}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Payload Size</dt>
                    <dd>
                      <code>{ir.automata.sizeBytes ?? 0} bytes</code>
                    </dd>
                  </div>
                  {ir.automata.metrics ? (
                    <>
                      <div>
                        <dt>NFA &rarr; Raw DFA &rarr; Min DFA</dt>
                        <dd>
                          <code>
                            {ir.automata.metrics.nfaStateCount} &rarr;{' '}
                            {ir.automata.metrics.rawDfaStateCount} &rarr;{' '}
                            {ir.automata.metrics.minDfaStateCount}
                          </code>
                        </dd>
                      </div>
                      <div>
                        <dt>Compression Ratio</dt>
                        <dd>
                          <code>{ir.automata.metrics.compressionRatio}</code>
                        </dd>
                      </div>
                    </>
                  ) : null}
                </dl>
                <div className="actions-row">
                  <button type="button" className="btn btn-secondary" onClick={onOpenAutomata}>
                    Lazy-load Automata DFA
                  </button>
                </div>
              </div>
            ) : (
              <p className="hint">Automata reference unavailable for this run.</p>
            )}
          </div>
        </div>
      ) : null}
    </StageStateBoundary>
  );
}

export { AutomataSubPanel } from './logs/AutomataSubPanel';
export { BlocklistBloomSubPanel } from './logs/BlocklistBloomSubPanel';
export { GeneratedCodeSubPanel } from './logs/GeneratedCodeSubPanel';
export { SecuritySubPanel } from './logs/SecuritySubPanel';

export function TestResultsSubPanel({
  selectedRunId,
  selectedSuite,
  stageState,
  running,
  runError,
  onSelectSuite,
  onRunSuite,
  onRetryStage,
}: Readonly<{
  selectedRunId: string | null;
  selectedSuite: TestSuiteKind;
  stageState: StageSlotState<TestSuiteStagePayload>;
  running: boolean;
  runError: string | null;
  onSelectSuite: (suite: TestSuiteKind) => void;
  onRunSuite: (runId: string, suite: TestSuiteKind) => void | Promise<void>;
  onRetryStage: () => void;
}>) {
  const [mismatchesOnly, setMismatchesOnly] = useState(false);

  if (!selectedRunId) {
    return (
      <div className="card-muted">
        <p>
          Select or compile a pipeline run first to execute or inspect the curated (72-case) or
          stress / known gaps (100-case) batch test suite.
        </p>
      </div>
    );
  }

  const data = stageState.data;
  const activeSuite = data?.suite ?? selectedSuite;
  const isStress = activeSuite === 'stress' || Boolean(data?.suiteLabel?.includes('stress'));
  const displayedCases = data
    ? mismatchesOnly
      ? data.cases.filter((c) => !c.matched)
      : data.cases
    : [];

  return (
    <div className="studio-stack">
      <div className="card-muted">
        <h3>Batch Test Suite Runner (POST /compiler/api/pipeline/test-suite)</h3>
        <div className="actions-row">
          <div className="field inline-field">
            <label htmlFor="test-suite-selector">Suite</label>
            <select
              id="test-suite-selector"
              disabled={running}
              value={selectedSuite}
              onChange={(e) => onSelectSuite(e.target.value as TestSuiteKind)}
            >
              <option value="curated">curated — 72 DSL 2.0 cases (baseline aligned)</option>
              <option value="stress">stress — 100 original cases (stress / known gaps)</option>
            </select>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={running}
            aria-busy={running}
            onClick={() => void onRunSuite(selectedRunId, selectedSuite)}
          >
            {running ? 'Running batch suite…' : `Run ${selectedSuite} suite`}
          </button>
        </div>

        <p className="hint">
          {selectedSuite === 'curated'
            ? 'Curated DSL 2.0 suite: tests length bounds, char classes, forbidden patterns, blacklist/Bloom, and strength tiers supported by the C++ engine.'
            : 'Stress / known gaps suite: includes intentional gap vectors (different baseline assumptions, unsupported WARN tier, unimplemented keyboard/substring heuristics, and UTF-8/runtime assumptions) so pass rate is expected below 100%.'}
        </p>

        {runError ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Batch test execution failed:</strong> {runError}
            </p>
          </div>
        ) : null}
      </div>

      {stageState.status === 'loading' ? (
        <div className="card-muted" role="status" aria-busy="true">
          <p>Loading persisted test_suite stage results…</p>
        </div>
      ) : stageState.status === 'error' ? (
        <div className="banner banner-error" role="alert">
          <p>
            <strong>Failed to load test_suite stage:</strong> {stageState.message}
          </p>
          <button type="button" className="btn btn-secondary" onClick={onRetryStage}>
            Retry
          </button>
        </div>
      ) : !data ? (
        <div className="card-muted">
          <p>
            No persisted batch test results for this run yet. Select <code>curated</code> or{' '}
            <code>stress</code> and click <strong>Run {selectedSuite} suite</strong>.
          </p>
        </div>
      ) : (
        <div className="studio-stack">
          <div
            className={`banner ${
              isStress ? 'banner-warning' : data.mismatchCount === 0 ? 'banner-success' : 'banner-error'
            }`}
            role="status"
          >
            <p>
              <strong>Suite:</strong>{' '}
              <code>{data.suiteLabel ?? data.suite ?? 'curated'}</code> &middot; Matched:{' '}
              <code>
                {data.matchedCount}/{data.totalCases} ({data.passRate}%)
              </code>{' '}
              &middot; Mismatches: <code>{data.mismatchCount}</code> &middot; Duration:{' '}
              <code>{data.durationMs} ms</code>
            </p>
            {isStress ? (
              <p className="hint">
                Honest label: &ldquo;stress / known gaps&rdquo; — mismatches against strict legacy/heuristic
                assumptions are expected and documented rather than masked.
              </p>
            ) : null}
          </div>

          <dl className="kv-grid">
            <div>
              <dt>Accepted</dt>
              <dd>{data.acceptedCount}</dd>
            </div>
            <div>
              <dt>Rejected</dt>
              <dd>{data.rejectedCount}</dd>
            </div>
            <div>
              <dt>Matched</dt>
              <dd>{data.matchedCount}</dd>
            </div>
            <div>
              <dt>Mismatches</dt>
              <dd>{data.mismatchCount}</dd>
            </div>
          </dl>

          <div className="actions-row">
            <label>
              <input
                type="checkbox"
                checked={mismatchesOnly}
                onChange={(e) => setMismatchesOnly(e.target.checked)}
              />{' '}
              Show mismatches only ({data.mismatchCount})
            </label>
          </div>

          {displayedCases.length === 0 ? (
            <div className="card-muted">
              <p>No test cases match the current filter.</p>
            </div>
          ) : (
            <div
              tabIndex={0}
              role="region"
              aria-labelledby="test-suite-results-caption"
              className="table-wrap"
            >
              <table>
                <caption id="test-suite-results-caption">
                  Test suite cases ({displayedCases.length} shown of {data.totalCases})
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Case ID</th>
                    <th scope="col">Category</th>
                    <th scope="col">Expected</th>
                    <th scope="col">Actual</th>
                    <th scope="col">Match</th>
                    <th scope="col">Duration</th>
                    <th scope="col">Reasons</th>
                  </tr>
                </thead>
                <tbody>
                  {displayedCases.map((tc) => (
                    <tr key={tc.id}>
                      <th>
                        <code>{tc.id}</code>
                      </th>
                      <td>{tc.category}</td>
                      <td>
                        <code>{tc.expectedOutcome}</code>
                      </td>
                      <td>
                        <code>{tc.actualVerdict}</code>
                      </td>
                      <td>
                        <span className="pill">{tc.matched ? 'MATCH' : 'MISMATCH'}</span>
                      </td>
                      <td>{tc.durationMs.toFixed(2)} ms</td>
                      <td>{tc.reasons && tc.reasons.length > 0 ? tc.reasons.join('; ') : tc.actual ?? 'None'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
