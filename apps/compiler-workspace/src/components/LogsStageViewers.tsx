'use client';

import { type ReactNode, useState } from 'react';
import type {
  AstNodeItem,
  AstStagePayload,
  AuditStagePayload,
  AutomataReference,
  AutomataStagePayload,
  BloomManifestPayload,
  ConstraintsStageResult,
  GuardStageResult,
  IrStagePayload,
  PipelineEvaluateResponse,
  TestSuiteKind,
  TestSuiteStagePayload,
  TokensStagePayload,
  ValidatorStagePayload,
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

export function TokensSubPanel({
  selectedRunId,
  state,
  onRetry,
}: Readonly<{
  selectedRunId: string | null;
  state: StageSlotState<TokensStagePayload>;
  onRetry: () => void;
}>) {
  const [hideNewlines, setHideNewlines] = useState(false);
  const items = state.data?.items ?? [];
  const visibleItems = hideNewlines ? items.filter((t) => t.type !== 'Newline') : items;

  return (
    <StageStateBoundary
      title="Tokens"
      selectedRunId={selectedRunId}
      state={state}
      onRetry={onRetry}
    >
      {state.data ? (
        <div className="studio-stack">
          <div className="card-muted">
            <div className="actions-row" style={{ marginBlockStart: 0, justifyContent: 'space-between' }}>
              <div>
                <strong>Total tokens:</strong> <code>{state.data.count}</code> &middot;{' '}
                <strong>Decision:</strong>{' '}
                <span className="pill">{state.data.decision ?? (state.data.ok ? 'PROCEED' : 'BLOCK')}</span>
              </div>
              <label className="checkbox-inline">
                <input
                  type="checkbox"
                  checked={hideNewlines}
                  onChange={(e) => setHideNewlines(e.target.checked)}
                />
                <span>Hide Newline tokens</span>
              </label>
            </div>
          </div>

          {visibleItems.length === 0 ? (
            <div className="card-muted">
              <p>No tokens recorded for this stage.</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">Type</th>
                    <th scope="col">Lexeme</th>
                    <th scope="col">Line</th>
                    <th scope="col">Col</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleItems.map((tok, idx) => (
                    <tr key={`${tok.line}-${tok.col}-${idx}`}>
                      <td>{idx + 1}</td>
                      <td>
                        <span className="pill">{tok.type}</span>
                      </td>
                      <td>
                        <code>{tok.lexeme}</code>
                      </td>
                      <td>{tok.line}</td>
                      <td>{tok.col}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </StageStateBoundary>
  );
}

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

const DFA_PAGE_SIZE = 25;

export function AutomataSubPanel({
  selectedRunId,
  automataRef,
  state,
  onRetry,
}: Readonly<{
  selectedRunId: string | null;
  automataRef: AutomataReference | null;
  state: StageSlotState<AutomataStagePayload>;
  onRetry: () => void;
}>) {
  const [page, setPage] = useState(0);
  const metrics = state.data?.metrics ?? automataRef?.metrics ?? null;
  const dfa = state.data?.dfa ?? null;
  const allStates = dfa?.states ?? [];
  const totalPages = Math.max(1, Math.ceil(allStates.length / DFA_PAGE_SIZE));
  const clampedPage = Math.min(page, totalPages - 1);
  const pageStates = allStates.slice(
    clampedPage * DFA_PAGE_SIZE,
    (clampedPage + 1) * DFA_PAGE_SIZE,
  );

  return (
    <div className="studio-stack">
      {automataRef ? (
        <div className="card-muted">
          <h3>IR Automata Reference</h3>
          <dl className="kv-grid">
            <div>
              <dt>Available</dt>
              <dd>{automataRef.available ? 'Yes' : 'No'}</dd>
            </div>
            <div>
              <dt>Lazy Fetch URL</dt>
              <dd>
                <code>{automataRef.fetchUrl}</code>
              </dd>
            </div>
            {metrics ? (
              <div>
                <dt>States (NFA / Raw / Min)</dt>
                <dd>
                  <code>
                    {metrics.nfaStateCount} / {metrics.rawDfaStateCount} / {metrics.minDfaStateCount}
                  </code>
                </dd>
              </div>
            ) : null}
          </dl>
        </div>
      ) : null}

      <StageStateBoundary
        title="Automata DFA"
        selectedRunId={selectedRunId}
        state={state}
        onRetry={onRetry}
      >
        {state.data ? (
          <div className="studio-stack">
            {state.data.optimizations && state.data.optimizations.length > 0 ? (
              <div className="card-muted">
                <h3>Hopcroft Optimizations</h3>
                <ul className="error-list">
                  {state.data.optimizations.map((opt, idx) => (
                    <li key={idx}>
                      <strong>{opt.redundantConstraint ?? 'Optimization'}:</strong>{' '}
                      {opt.optimizationApplied ?? ''}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {dfa ? (
              <>
                <div className="card-muted">
                  <dl className="kv-grid">
                    <div>
                      <dt>Start State</dt>
                      <dd>
                        <code>q{dfa.startState}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>Minimized States</dt>
                      <dd>
                        <code>{dfa.stateCount}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>Accepting States</dt>
                      <dd>
                        <code>{dfa.acceptingStates?.length ?? 0}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>Reject / Trap States</dt>
                      <dd>
                        <code>{dfa.rejectStates?.length ?? 0}</code>
                      </dd>
                    </div>
                  </dl>
                </div>

                {allStates.length === 0 ? (
                  <div className="card-muted">
                    <p>No DFA state transitions were emitted.</p>
                  </div>
                ) : (
                  <div className="studio-stack">
                    <div className="actions-row" style={{ marginBlockStart: 0, justifyContent: 'space-between' }}>
                      <span className="hint">
                        Showing states {clampedPage * DFA_PAGE_SIZE + 1}–
                        {Math.min((clampedPage + 1) * DFA_PAGE_SIZE, allStates.length)} of{' '}
                        {allStates.length}
                      </span>
                      <div className="actions-row" style={{ marginBlockStart: 0 }}>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={clampedPage === 0}
                          onClick={() => setPage((p) => Math.max(0, p - 1))}
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={clampedPage >= totalPages - 1}
                          onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                        >
                          Next
                        </button>
                      </div>
                    </div>

                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">State</th>
                            <th scope="col">Role</th>
                            <th scope="col">Transitions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {pageStates.map((st) => {
                            const role = st.isRejectState
                              ? 'REJECT / TRAP'
                              : st.isAccepting
                                ? 'ACCEPT'
                                : 'INTERMEDIATE';
                            const transCount = Array.isArray(st.transitions)
                              ? st.transitions.length
                              : st.transitions
                                ? Object.keys(st.transitions).length
                                : 0;
                            return (
                              <tr key={st.id}>
                                <td>
                                  <code>q{st.id}</code>
                                </td>
                                <td>
                                  <span className="pill">{role}</span>
                                </td>
                                <td>
                                  <code>{transCount} outgoing edges</code>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </>
            ) : (
              <div className="card-muted">
                <p>DFA graph object unavailable in automata payload.</p>
              </div>
            )}
          </div>
        ) : null}
      </StageStateBoundary>
    </div>
  );
}

export function GeneratedCodeSubPanel({
  selectedRunId,
  validatorState,
  codeState,
  onRetryValidator,
  onLoadCode,
  onDownloadArtifact,
  exportBusy,
}: Readonly<{
  selectedRunId: string | null;
  validatorState: StageSlotState<ValidatorStagePayload>;
  codeState: StageSlotState<{ readonly code: string; readonly sha256Hex: string | null }>;
  onRetryValidator: () => void;
  onLoadCode: (artifactId: string) => void;
  onDownloadArtifact: (artifactId: string) => void;
  exportBusy: boolean;
}>) {
  const [copied, setCopied] = useState<'idle' | 'copied' | 'failed'>('idle');
  const validator = validatorState.data;
  const artifactId = validator?.artifactId;

  async function handleCopy(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      setCopied('copied');
    } catch {
      setCopied('failed');
    }
  }

  return (
    <StageStateBoundary
      title="Generated Code"
      selectedRunId={selectedRunId}
      state={validatorState}
      onRetry={onRetryValidator}
    >
      {validator ? (
        <div className="studio-stack">
          <div className="card-muted">
            <dl className="kv-grid">
              <div>
                <dt>Decision</dt>
                <dd>
                  <span className="pill">
                    {validator.decision ?? (validator.ok ? 'PROCEED' : 'BLOCK')}
                  </span>
                </dd>
              </div>
              <div>
                <dt>Artifact ID</dt>
                <dd>
                  <code>{artifactId ?? 'Unavailable'}</code>
                </dd>
              </div>
              <div>
                <dt>C++ Size</dt>
                <dd>
                  <code>{validator.cppSizeBytes ?? 0} bytes</code>
                </dd>
              </div>
              <div>
                <dt>SHA-256</dt>
                <dd>
                  <code>{validator.sha256Hex ? `${validator.sha256Hex.slice(0, 16)}…` : 'N/A'}</code>
                </dd>
              </div>
            </dl>
          </div>

          {!artifactId ? (
            <div className="card-muted">
              <h3>Validator Source Unavailable</h3>
              <p>
                No persisted C++ validator artifact ID is attached to this run (codegen did not
                emit a downloadable file).
              </p>
            </div>
          ) : codeState.status === 'idle' || codeState.status === 'loading' ? (
            <div className="card-muted" role="status" aria-busy="true">
              <p>Loading generated C++ validator source via step-up artifact endpoint…</p>
            </div>
          ) : codeState.status === 'unavailable' ? (
            <div className="card-muted">
              <h3>Validator Source Unavailable</h3>
              <p>{codeState.message}</p>
              {codeState.code === 'STEP_UP_REQUIRED' ? (
                <div className="actions-row">
                  <a href="/auth/account" className="btn btn-primary">
                    Verify passkey on Account security
                  </a>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => onLoadCode(artifactId)}
                  >
                    Retry preview
                  </button>
                </div>
              ) : null}
            </div>
          ) : codeState.status === 'error' ? (
            <div className="banner banner-error" role="alert">
              <p>
                <strong>Failed to load generated C++ source:</strong> {codeState.message}
              </p>
              <div className="actions-row">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onLoadCode(artifactId)}
                >
                  Retry
                </button>
              </div>
            </div>
          ) : codeState.data ? (
            <div className="studio-stack">
              <div className="code-toolbar">
                <span className="hint">
                  Read-only C++ validator ({codeState.data.code.split('\n').length} lines)
                </span>
                <div className="actions-row" style={{ marginBlockStart: 0 }}>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => void handleCopy(codeState.data!.code)}
                  >
                    {copied === 'copied'
                      ? 'Copied'
                      : copied === 'failed'
                        ? 'Copy failed'
                        : 'Copy code'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={exportBusy}
                    onClick={() => onDownloadArtifact(artifactId)}
                  >
                    Download C++ validator
                  </button>
                </div>
              </div>
              <pre className="code-viewer" aria-label="Generated C++ validator source" tabIndex={0}>
                <code>{codeState.data.code}</code>
              </pre>
            </div>
          ) : null}
        </div>
      ) : null}
    </StageStateBoundary>
  );
}

function formatEngineField(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined || value === '') {
    return 'Not provided by engine';
  }
  if (typeof value === 'boolean') {
    return value ? 'Yes' : 'No';
  }
  return String(value);
}

export function SecuritySubPanel({
  selectedRunId,
  guardState,
  auditState,
  latestEvaluate,
  onRetry,
}: Readonly<{
  selectedRunId: string | null;
  guardState: StageSlotState<GuardStageResult>;
  auditState: StageSlotState<AuditStagePayload>;
  latestEvaluate: PipelineEvaluateResponse | null;
  onRetry: () => void;
}>) {
  if (!selectedRunId) {
    return (
      <div className="card-muted">
        <p>
          Select or compile a pipeline run first to inspect the input security guard and static code
          audit stages.
        </p>
      </div>
    );
  }

  const guard = guardState.data;
  const audit = auditState.data;
  const matchingEvaluate =
    latestEvaluate && latestEvaluate.runId === selectedRunId ? latestEvaluate : null;

  return (
    <div className="studio-stack">
      <div className="card-muted">
        <h3>Input Guard (Gate #1 — Stage: guard)</h3>
        {guardState.status === 'loading' ? (
          <p role="status" aria-busy="true">
            Loading input guard assessment…
          </p>
        ) : guardState.status === 'unavailable' ? (
          <p>
            Not provided by engine: {guardState.message ?? 'Guard stage was not recorded for this run.'}
          </p>
        ) : guardState.status === 'error' ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Failed to load guard stage:</strong> {guardState.message}
            </p>
            <button type="button" className="btn btn-secondary" onClick={onRetry}>
              Retry
            </button>
          </div>
        ) : guard ? (
          <dl className="kv-grid">
            <div>
              <dt>Decision / Outcome</dt>
              <dd>
                <code>{guard.decision ?? (guard.ok ? 'PASS' : 'BLOCK')}</code>
              </dd>
            </div>
            <div>
              <dt>Attack Flagged</dt>
              <dd>{formatEngineField(guard.isAttack)}</dd>
            </div>
            <div>
              <dt>Category</dt>
              <dd>
                <code>{formatEngineField(guard.categoryName)}</code>
              </dd>
            </div>
            <div>
              <dt>Risk Level</dt>
              <dd>{formatEngineField(guard.riskLevel)}</dd>
            </div>
            <div>
              <dt>Pattern Detected</dt>
              <dd>{formatEngineField(guard.attackPatternDetected)}</dd>
            </div>
            <div>
              <dt>Mitigation Action</dt>
              <dd>
                <code>{formatEngineField(guard.mitigationAction)}</code>
              </dd>
            </div>
            <div>
              <dt>Explanation</dt>
              <dd>{formatEngineField(guard.explanation)}</dd>
            </div>
          </dl>
        ) : (
          <p>Not provided by engine.</p>
        )}
      </div>

      <div className="card-muted">
        <h3>Generated Validator Audit (Gate #2 — Stage: audit)</h3>
        {auditState.status === 'loading' ? (
          <p role="status" aria-busy="true">
            Loading Gate #2 security audit…
          </p>
        ) : auditState.status === 'unavailable' ? (
          <p>
            Not provided by engine:{' '}
            {auditState.message ?? 'Audit stage did not execute or was not recorded for this run.'}
          </p>
        ) : auditState.status === 'error' ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Failed to load audit stage:</strong> {auditState.message}
            </p>
            <button type="button" className="btn btn-secondary" onClick={onRetry}>
              Retry
            </button>
          </div>
        ) : audit ? (
          <div className="studio-stack">
            <dl className="kv-grid">
              <div>
                <dt>Gate #2 Passed</dt>
                <dd>{formatEngineField(audit.gate2_passed)}</dd>
              </div>
              <div>
                <dt>Audit Decision</dt>
                <dd>
                  <code>{formatEngineField(audit.decision)}</code>
                </dd>
              </div>
              <div>
                <dt>Checks Recorded</dt>
                <dd>{audit.checklist ? audit.checklist.length : 'Not provided by engine'}</dd>
              </div>
            </dl>
            {audit.checklist && audit.checklist.length > 0 ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Invariant</th>
                      <th>Status</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audit.checklist.map((item, idx) => (
                      <tr key={`${idx}-${item.name}`}>
                        <td>{item.name}</td>
                        <td>{item.passed ? 'PASS' : 'FAIL'}</td>
                        <td>{item.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p>Audit checklist details were not provided by engine.</p>
            )}
          </div>
        ) : (
          <p>Not provided by engine.</p>
        )}
      </div>

      <div className="card-muted">
        <h3>Latest Runtime Evaluation Findings</h3>
        {matchingEvaluate ? (
          <div className="studio-stack">
            <dl className="kv-grid">
              <div>
                <dt>Verdict</dt>
                <dd>
                  <code>{matchingEvaluate.verdict}</code>
                </dd>
              </div>
              <div>
                <dt>Security Approved</dt>
                <dd>{formatEngineField(matchingEvaluate.securityApproved)}</dd>
              </div>
              <div>
                <dt>Policy Compliant</dt>
                <dd>{formatEngineField(matchingEvaluate.policyCompliant)}</dd>
              </div>
              <div>
                <dt>Tier</dt>
                <dd>{formatEngineField(matchingEvaluate.tier)}</dd>
              </div>
            </dl>
            {matchingEvaluate.criticalFindings && matchingEvaluate.criticalFindings.length > 0 ? (
              <ul>
                {matchingEvaluate.criticalFindings.map((finding, idx) => (
                  <li key={`${idx}-${finding}`}>{finding}</li>
                ))}
              </ul>
            ) : (
              <p className="hint">No critical security findings reported by engine.</p>
            )}
          </div>
        ) : (
          <p>
            Not provided by engine: run an evaluation in the Password Test tab to display
            password-specific security findings for this run.
          </p>
        )}
      </div>
    </div>
  );
}

export function BlocklistBloomSubPanel({
  selectedRunId,
  validatorState,
  constraintsState,
  latestEvaluate,
  onRetry,
}: Readonly<{
  selectedRunId: string | null;
  validatorState: StageSlotState<ValidatorStagePayload>;
  constraintsState: StageSlotState<ConstraintsStageResult>;
  latestEvaluate: PipelineEvaluateResponse | null;
  onRetry: () => void;
}>) {
  if (!selectedRunId) {
    return (
      <div className="card-muted">
        <p>
          Select or compile a pipeline run first to inspect the policy blacklist and synthesized Bloom
          filter manifest.
        </p>
      </div>
    );
  }

  const manifest = (validatorState.data?.bloomManifest ?? null) as BloomManifestPayload | null;
  const constraints = constraintsState.data;
  const matchingEvaluate =
    latestEvaluate && latestEvaluate.runId === selectedRunId ? latestEvaluate : null;
  const bloomCheck = matchingEvaluate?.bloomCheck ?? null;
  const dictionary = matchingEvaluate?.dictionary ?? null;

  return (
    <div className="studio-stack">
      <div className="card-muted">
        <h3>DSL Policy Blacklist (Stage: constraints)</h3>
        {constraintsState.status === 'loading' ? (
          <p role="status" aria-busy="true">
            Loading semantic constraints…
          </p>
        ) : constraintsState.status === 'unavailable' ? (
          <p>
            Not provided by engine:{' '}
            {constraintsState.message ?? 'Constraints stage was not recorded for this run.'}
          </p>
        ) : constraintsState.status === 'error' ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Failed to load constraints stage:</strong> {constraintsState.message}
            </p>
            <button type="button" className="btn btn-secondary" onClick={onRetry}>
              Retry
            </button>
          </div>
        ) : constraints ? (
          <dl className="kv-grid">
            <div>
              <dt>Blacklist Tokens</dt>
              <dd>
                {constraints.blacklist && constraints.blacklist.length > 0 ? (
                  <code>{constraints.blacklist.join(', ')}</code>
                ) : (
                  'None configured in DSL'
                )}
              </dd>
            </div>
            <div>
              <dt>Minimum Strength Requirement</dt>
              <dd>{formatEngineField(constraints.minStrength)}</dd>
            </div>
          </dl>
        ) : (
          <p>Not provided by engine.</p>
        )}
      </div>

      <div className="card-muted">
        <h3>Static RODATA Bloom Filter Manifest (Stage: validator)</h3>
        {validatorState.status === 'loading' ? (
          <p role="status" aria-busy="true">
            Loading validator Bloom manifest…
          </p>
        ) : validatorState.status === 'unavailable' ? (
          <p>
            Not provided by engine:{' '}
            {validatorState.message ?? 'Validator stage did not run for this policy.'}
          </p>
        ) : validatorState.status === 'error' ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Failed to load validator stage:</strong> {validatorState.message}
            </p>
            <button type="button" className="btn btn-secondary" onClick={onRetry}>
              Retry
            </button>
          </div>
        ) : !manifest ? (
          <p>Not provided by engine: no Bloom manifest was attached to the validator artifact.</p>
        ) : (
          <div className="studio-stack">
            <dl className="kv-grid">
              <div>
                <dt>Synthesis Status</dt>
                <dd>
                  <code>{formatEngineField(manifest.synthesis_status)}</code>
                </dd>
              </div>
              <div>
                <dt>Filter Geometry</dt>
                <dd>
                  {manifest.bloom_filter
                    ? `m=${formatEngineField(manifest.bloom_filter.m_bits)} bits (${formatEngineField(manifest.bloom_filter.m_bytes)} bytes), k=${formatEngineField(manifest.bloom_filter.k_hash_functions)}`
                    : 'Not provided by engine'}
                </dd>
              </div>
              <div>
                <dt>Target / Theoretical FPR</dt>
                <dd>
                  {manifest.bloom_filter
                    ? `${formatEngineField(manifest.bloom_filter.target_false_positive_probability)} / ${formatEngineField(manifest.bloom_filter.theoretical_expected_false_positive_probability)}`
                    : 'Not provided by engine'}
                </dd>
              </div>
              <div>
                <dt>Exact Canonical Keys</dt>
                <dd>{formatEngineField(manifest.exact_verification?.exact_keys_count)}</dd>
              </div>
              <div>
                <dt>Corpus Summary</dt>
                <dd>{formatEngineField(manifest.corpus_summary?.status_message)}</dd>
              </div>
              <div>
                <dt>Leetspeak Heuristic</dt>
                <dd>{formatEngineField(manifest.leetspeak_analysis?.matching_rule)}</dd>
              </div>
            </dl>

            {manifest.provenance && manifest.provenance.length > 0 ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Corpus Source</th>
                      <th>Type</th>
                      <th>Valid Entries</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {manifest.provenance.map((src, idx) => (
                      <tr key={`${idx}-${src.source_id ?? 'source'}`}>
                        <td>
                          <code>{formatEngineField(src.source_id)}</code>
                        </td>
                        <td>{formatEngineField(src.source_type)}</td>
                        <td>{formatEngineField(src.valid_entry_count)}</td>
                        <td>{formatEngineField(src.status_message)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        )}
      </div>

      <div className="card-muted">
        <h3>Latest Evaluation Bloom &amp; Dictionary Probe</h3>
        {bloomCheck || dictionary ? (
          <dl className="kv-grid">
            <div>
              <dt>Bloom Status</dt>
              <dd>
                <code>{formatEngineField(bloomCheck?.status)}</code>
              </dd>
            </div>
            <div>
              <dt>In Bloom / Exact Table</dt>
              <dd>
                {formatEngineField(bloomCheck?.inBloomFilter)} /{' '}
                {formatEngineField(bloomCheck?.inExactTable)}
              </dd>
            </div>
            <div>
              <dt>Dictionary Status</dt>
              <dd>{formatEngineField(dictionary?.blocklistStatus)}</dd>
            </div>
            <div>
              <dt>Match Category</dt>
              <dd>{formatEngineField(dictionary?.matchCategory)}</dd>
            </div>
            <div>
              <dt>Probes / Set Bits</dt>
              <dd>
                {formatEngineField(bloomCheck?.probeCount)} /{' '}
                {formatEngineField(bloomCheck?.setBitsCount)}
              </dd>
            </div>
            <div>
              <dt>Probe Indices</dt>
              <dd>
                {bloomCheck?.probeIndices && bloomCheck.probeIndices.length > 0 ? (
                  <code>{bloomCheck.probeIndices.join(', ')}</code>
                ) : (
                  'Not provided by engine'
                )}
              </dd>
            </div>
          </dl>
        ) : (
          <p>
            Not provided by engine: run a check in the Password Test tab to inspect live Bloom bit
            probes and dictionary match results.
          </p>
        )}
      </div>
    </div>
  );
}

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
