'use client';

import type { FormEvent } from 'react';
import {
  extractPipelineErrors,
  type PipelineCompileResponse,
} from '@/lib/compiler/pipeline-client';

export interface CompilerTabPanelProps {
  readonly policyName: string;
  readonly dslSource: string;
  readonly compiling: boolean;
  readonly requestError: string | null;
  readonly result: PipelineCompileResponse | null;
  readonly exportBusy: boolean;
  readonly onPolicyNameChange: (value: string) => void;
  readonly onDslSourceChange: (value: string) => void;
  readonly onResetSample: () => void;
  readonly onCompile: (approvedRepair?: 'A' | 'B') => void | Promise<void>;
  readonly onOpenTelemetry: (runId: string) => void;
  readonly onExportArtifact: (artifactId: string) => void | Promise<void>;
}

function formatOptionalBound(val: number | undefined): string {
  return typeof val === 'number' && val >= 0 ? String(val) : 'Unbounded';
}

export function CompilerTabPanel({
  policyName,
  dslSource,
  compiling,
  requestError,
  result,
  exportBusy,
  onPolicyNameChange,
  onDslSourceChange,
  onResetSample,
  onCompile,
  onOpenTelemetry,
  onExportArtifact,
}: Readonly<CompilerTabPanelProps>) {
  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void onCompile();
  }

  const extractedErrors = result ? extractPipelineErrors(result) : [];
  const guard = result?.stages.guard ?? null;
  const constraints = result?.stages.constraints ?? null;
  const candidates = result?.stages.ast?.candidates ?? [];

  return (
    <section
      id="panel-compiler"
      role="tabpanel"
      aria-labelledby="tab-compiler"
      className="studio-stack"
    >
      <div className="grid-2">
        <div className="card">
          <h2>DSL 2.0 Policy Compiler</h2>
          <p>
            Submit Password Policy DSL 2.0 rules to the native 8-agent C++ compiler pipeline (
            <code>POST /compiler/api/pipeline/compile</code>).
          </p>

          <form onSubmit={handleSubmit}>
            <div className="field">
              <label htmlFor="policy-name">Policy name</label>
              <input
                id="policy-name"
                name="name"
                type="text"
                maxLength={64}
                required
                disabled={compiling}
                value={policyName}
                onChange={(e) => onPolicyNameChange(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="policy-dsl">Policy DSL</label>
              <textarea
                id="policy-dsl"
                name="dslSource"
                required
                disabled={compiling}
                spellCheck={false}
                value={dslSource}
                onChange={(e) => onDslSourceChange(e.target.value)}
              />
            </div>

            <div className="actions-row">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={compiling}
                aria-busy={compiling}
              >
                {compiling ? 'Compiling pipeline…' : 'Compile policy'}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={compiling}
                onClick={onResetSample}
              >
                Reset DSL 2.0 sample
              </button>
            </div>
          </form>

          {compiling ? (
            <div className="card-muted" role="status" aria-busy="true">
              <p>Executing native compiler stages (guard &rarr; lex &rarr; parse &rarr; semantic &rarr; ir &rarr; codegen &rarr; audit &rarr; test)…</p>
            </div>
          ) : null}

          {requestError ? (
            <div className="banner banner-error" role="alert">
              <p>
                <strong>Compilation request failed:</strong> {requestError}
              </p>
            </div>
          ) : null}
        </div>

        <div className="card">
          <h2>Compilation Verdict &amp; Stage Output</h2>

          {!result && !compiling ? (
            <div className="card-muted">
              <p>
                No pipeline run executed in this session yet. Edit the DSL 2.0 specification and
                click <strong>Compile policy</strong> to inspect the verdict, guard assessment,
                extracted constraints, and line diagnostics.
              </p>
            </div>
          ) : null}

          {result ? (
            <div className="studio-stack">
              <div
                className={`banner ${
                  result.ok
                    ? 'banner-success'
                    : result.hitlRequired
                      ? 'banner-warning'
                      : 'banner-error'
                }`}
                role={result.ok ? 'status' : 'alert'}
              >
                <p>
                  <strong>Verdict:</strong>{' '}
                  {result.ok
                    ? 'COMPILED (All 8 stages passed)'
                    : result.hitlRequired
                      ? `HITL REQUIRED at ${result.blockedAt ?? 'parse'}`
                      : `BLOCKED at ${result.blockedAt ?? 'pipeline'}`}
                </p>
                <p className="hint">
                  Run ID: <code>{result.runId}</code> &middot; Total:{' '}
                  <code>{result.durationsMs.total ?? 0} ms</code>
                </p>
                <div className="actions-row">
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => onOpenTelemetry(result.runId)}
                  >
                    Inspect Telemetry/Diagnostics
                  </button>
                  {result.artifact ? (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={exportBusy}
                      onClick={() => void onExportArtifact(result.artifact!.id)}
                    >
                      Download C++ validator
                    </button>
                  ) : null}
                </div>
              </div>

              {result.hitlRequired && candidates.length > 0 ? (
                <div className="card-muted">
                  <h3>Ambiguous Rule Repair Options (Human-in-the-Loop)</h3>
                  <div className="actions-row">
                    {candidates.map((cand) => (
                      <button
                        key={cand.id}
                        type="button"
                        className="btn btn-secondary"
                        disabled={compiling}
                        onClick={() => {
                          if (cand.id === 'A' || cand.id === 'B') {
                            void onCompile(cand.id);
                          }
                        }}
                      >
                        Approve {cand.id}: {cand.candidateText}
                      </button>
                    ))}
                  </div>
                </div>
              ) : null}

              <div className="card-muted">
                <h3>Agent 0 Guard Result</h3>
                {guard ? (
                  <dl className="kv-grid">
                    <div>
                      <dt>Decision</dt>
                      <dd>
                        <span className="pill">{guard.decision ?? (guard.ok ? 'PASS' : 'BLOCK')}</span>
                      </dd>
                    </div>
                    <div>
                      <dt>Category</dt>
                      <dd>
                        <code>{guard.categoryName ?? 'BENIGN_SAFE'}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>Risk Level</dt>
                      <dd>
                        <code>{guard.riskLevel ?? 'SAFE'}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>Attack Detected</dt>
                      <dd>{guard.isAttack ? 'Yes' : 'No'}</dd>
                    </div>
                  </dl>
                ) : (
                  <p className="hint">Guard stage data unavailable.</p>
                )}
              </div>

              <div className="card-muted">
                <h3>Compiled Constraints</h3>
                {constraints ? (
                  <dl className="kv-grid">
                    <div>
                      <dt>Decision</dt>
                      <dd>
                        <span className="pill">{constraints.decision ?? (constraints.ok ? 'APPROVE' : 'REJECT')}</span>
                      </dd>
                    </div>
                    <div>
                      <dt>Length Bounds</dt>
                      <dd>
                        <code>
                          {formatOptionalBound(constraints.minLength)} ..{' '}
                          {formatOptionalBound(constraints.maxLength)}
                        </code>
                      </dd>
                    </div>
                    <div>
                      <dt>Character Minimums</dt>
                      <dd>
                        <code>
                          U={constraints.minUpper ?? 0} L={constraints.minLower ?? 0} D=
                          {constraints.minDigit ?? 0} S={constraints.minSpecial ?? 0}
                        </code>
                      </dd>
                    </div>
                    <div>
                      <dt>Pattern Rules</dt>
                      <dd>
                        <code>
                          spaces={constraints.noSpaces === 1 ? 'forbid' : 'allow'} seq=
                          {formatOptionalBound(constraints.maxSequence)} rep=
                          {formatOptionalBound(constraints.maxRepeated)}
                        </code>
                      </dd>
                    </div>
                    <div>
                      <dt>Minimum Strength</dt>
                      <dd>
                        <code>{constraints.minStrength ?? 'none'}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>Blacklist Terms</dt>
                      <dd>
                        {constraints.blacklist && constraints.blacklist.length > 0 ? (
                          <code>{constraints.blacklist.join(', ')}</code>
                        ) : (
                          <span className="hint">None</span>
                        )}
                      </dd>
                    </div>
                  </dl>
                ) : (
                  <p className="hint">
                    Constraints not reached (pipeline halted at {result.blockedAt ?? 'earlier stage'}).
                  </p>
                )}
              </div>

              <div className="card-muted">
                <h3>Errors &amp; Line Diagnostics</h3>
                {extractedErrors.length === 0 ? (
                  <p>No compiler errors detected.</p>
                ) : (
                  <ul className="error-list">
                    {extractedErrors.map((err, idx) => (
                      <li key={`${err.stage}-${idx}`}>
                        <span className="pill">
                          {err.line !== null
                            ? `Line ${err.line}${err.col !== null ? `:${err.col}` : ''}`
                            : 'Line N/A'}
                        </span>{' '}
                        <code>{err.stage}</code>: {err.message}
                        {err.detail ? <div className="hint">{err.detail}</div> : null}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </section>
  );
}
