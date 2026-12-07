'use client';

import { useState, type FormEvent } from 'react';
import type {
  PipelineEvaluateResponse,
  PipelineRunSummaryItem,
} from '@/lib/compiler/pipeline-client';

const MASKED_INPUT_TYPE = 'password';

export interface PasswordTestRequestError {
  readonly status: number | null;
  readonly code: string;
  readonly message: string;
  readonly retryAfterSeconds: number | null;
}

export interface PasswordTestTabPanelProps {
  readonly selectedRunId: string | null;
  readonly availableRuns: readonly PipelineRunSummaryItem[];
  readonly runsLoading: boolean;
  readonly runsError: string | null;
  readonly evaluating: boolean;
  readonly requestError: PasswordTestRequestError | null;
  readonly result: PipelineEvaluateResponse | null;
  readonly onSelectRun: (runId: string) => void;
  readonly onRefreshRuns: () => void | Promise<void>;
  readonly onEvaluate: (runId: string, candidatePassword: string) => Promise<void>;
  readonly onGoToCompiler: () => void;
}

function formatNotProvided(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined || value === '') {
    return 'Not provided by engine';
  }
  if (typeof value === 'boolean') {
    return value ? 'Yes' : 'No';
  }
  return String(value);
}

function formatStringArray(values: readonly string[] | undefined): string {
  if (!values || values.length === 0) {
    return 'None';
  }
  return values.join(', ');
}

export function PasswordTestTabPanel({
  selectedRunId,
  availableRuns,
  runsLoading,
  runsError,
  evaluating,
  requestError,
  result,
  onSelectRun,
  onRefreshRuns,
  onEvaluate,
  onGoToCompiler,
}: Readonly<PasswordTestTabPanelProps>) {
  // Ephemeral local state only: never persisted, never logged, and cleared immediately on submit/run change/unmount.
  const [candidatePassword, setCandidatePassword] = useState('');
  const [inputValidationError, setInputValidationError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!selectedRunId) {
      setInputValidationError('Compile or select a pipeline run before evaluating a password.');
      return;
    }
    if (candidatePassword.length === 0) {
      setInputValidationError('Enter a candidate password to test against the selected policy run.');
      return;
    }

    const passwordToSubmit = candidatePassword;
    setInputValidationError(null);
    setCandidatePassword('');

    try {
      await onEvaluate(selectedRunId, passwordToSubmit);
    } finally {
      setCandidatePassword('');
    }
  }

  const rules = result?.rules;
  const composition = result?.composition;
  const entropy = result?.entropy;
  const patterns = result?.patterns;
  const dictionary = result?.dictionary;
  const bloomCheck = result?.bloomCheck;
  const ruleViolations = result?.ruleViolations ?? [];
  const criticalFindings = result?.criticalFindings ?? [];
  const advisoryNotes = result?.advisoryNotes ?? [];

  return (
    <section
      id="panel-password-test"
      role="tabpanel"
      aria-labelledby="tab-password-test"
      className="studio-stack"
    >
      <div className="grid-2">
        <div className="card">
          <h2>Candidate Password Evaluation</h2>
          <p>
            Evaluate a candidate password against a compiled run using the native C++ evaluator (
            <code>POST /compiler/api/pipeline/evaluate</code>). Input stays masked, is never stored
            or logged, and clears immediately after each check.
          </p>

          <div className="field">
            <label htmlFor="password-test-run-select">Target pipeline run</label>
            <div className="actions-row">
              <select
                id="password-test-run-select"
                name="runId"
                disabled={evaluating || runsLoading || availableRuns.length === 0}
                value={selectedRunId ?? ''}
                onChange={(e) => {
                  setCandidatePassword('');
                  setInputValidationError(null);
                  if (e.target.value) {
                    onSelectRun(e.target.value);
                  }
                }}
              >
                {availableRuns.length === 0 ? (
                  <option value="">No compiled runs available yet</option>
                ) : null}
                {availableRuns.map((run) => (
                  <option key={run.runId} value={run.runId}>
                    {run.policyName} — {run.runId.slice(0, 8)} ({run.ok ? 'Compiled' : run.hitlRequired ? 'HITL' : 'Blocked'})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={runsLoading || evaluating}
                onClick={() => void onRefreshRuns()}
              >
                {runsLoading ? 'Refreshing…' : 'Refresh runs'}
              </button>
            </div>
          </div>

          {runsError ? (
            <div className="banner banner-error" role="alert">
              <p>
                <strong>Could not load runs:</strong> {runsError}
              </p>
            </div>
          ) : null}

          {!selectedRunId && !runsLoading ? (
            <div className="card-muted">
              <p>
                No compiled policy run is selected yet. Compile a DSL 2.0 policy first, then return
                here to evaluate candidate passwords against it.
              </p>
              <button type="button" className="btn btn-primary" onClick={onGoToCompiler}>
                Go to Compiler
              </button>
            </div>
          ) : (
            <form onSubmit={(e) => void handleSubmit(e)} aria-label="Evaluate candidate password" method="post">
              <div className="field">
                <label htmlFor="candidate-password">
                  Candidate password <span aria-hidden="true">*</span>
                </label>
                <input
                  id="candidate-password"
                  name="candidatePassword"
                  type={MASKED_INPUT_TYPE}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  enterKeyHint="done"
                  maxLength={128}
                  required
                  disabled={evaluating}
                  aria-describedby="candidate-password-help candidate-password-error"
                  aria-invalid={inputValidationError ? 'true' : undefined}
                  value={candidatePassword}
                  onChange={(e) => {
                    setCandidatePassword(e.target.value);
                    if (inputValidationError && e.target.value.length > 0) {
                      setInputValidationError(null);
                    }
                  }}
                />
                <span id="candidate-password-help" className="hint">
                  1–128 printable ASCII characters. Input is masked and cleared right after submit.
                </span>
                {inputValidationError ? (
                  <p id="candidate-password-error" className="banner banner-error" role="alert">
                    {inputValidationError}
                  </p>
                ) : null}
              </div>

              <div className="actions-row">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={evaluating}
                  aria-busy={evaluating}
                >
                  {evaluating ? 'Evaluating password…' : 'Evaluate password'}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={evaluating || candidatePassword.length === 0}
                  onClick={() => {
                    setCandidatePassword('');
                    setInputValidationError(null);
                  }}
                >
                  Clear input
                </button>
              </div>
            </form>
          )}

          {evaluating ? (
            <div className="card-muted" role="status" aria-busy="true">
              <p>Running native policy rules, entropy check, leetspeak normalizer, and Bloom lookup…</p>
            </div>
          ) : null}

          {requestError ? (
            <div
              className={`banner ${requestError.status === 429 ? 'banner-warning' : 'banner-error'}`}
              role="alert"
            >
              <p>
                <strong>
                  {requestError.status === 429
                    ? 'Evaluation rate limit reached (HTTP 429):'
                    : 'Password evaluation failed:'}
                </strong>{' '}
                {requestError.message}
              </p>
              <p className="hint">
                Error code: <code>{requestError.code}</code>
                {requestError.retryAfterSeconds !== null ? (
                  <>
                    {' '}
                    &middot; Retry after: <code>{requestError.retryAfterSeconds}s</code>
                  </>
                ) : null}
              </p>
            </div>
          ) : null}
        </div>

        <div className="card">
          <h2>Evaluation Verdict &amp; Diagnostics</h2>

          {!result && !evaluating ? (
            <div className="card-muted">
              <p>
                No candidate password evaluated for this view yet. Enter a masked candidate password
                and select <strong>Evaluate password</strong> to inspect rule compliance, blocklist
                screening, and Bloom filter lookup results.
              </p>
            </div>
          ) : null}

          {result ? (
            <div className="studio-stack" role="status" aria-live="polite">
              <div
                className={`banner ${result.accepted ? 'banner-success' : 'banner-error'}`}
                role={result.accepted ? 'status' : 'alert'}
              >
                <p>
                  <strong>Verdict:</strong> {result.verdict}{' '}
                  {result.tier ? (
                    <span className="pill">Tier: {result.tier}</span>
                  ) : null}
                </p>
                {result.recommendedAction ? <p>{result.recommendedAction}</p> : null}
                <p className="hint">
                  Policy: <code>{result.policyName}</code> &middot; Run:{' '}
                  <code>{result.runId}</code>
                  {typeof result.score === 'number' && typeof result.maxScore === 'number' ? (
                    <>
                      {' '}
                      &middot; Score:{' '}
                      <code>
                        {result.score}/{result.maxScore}
                      </code>
                    </>
                  ) : null}
                  {typeof result.evaluationDurationMs === 'number' ? (
                    <>
                      {' '}
                      &middot; Engine: <code>{result.evaluationDurationMs.toFixed(2)} ms</code>
                    </>
                  ) : null}
                </p>
              </div>

              <div className="kv-grid">
                <div className="kv-item">
                  <span>Policy Compliant</span>
                  <strong>{formatNotProvided(result.policyCompliant)}</strong>
                </div>
                <div className="kv-item">
                  <span>Security Approved</span>
                  <strong>{formatNotProvided(result.securityApproved)}</strong>
                </div>
                <div className="kv-item">
                  <span>Entropy</span>
                  <strong>
                    {entropy && typeof entropy.entropyBits === 'number'
                      ? `${entropy.entropyBits.toFixed(2)} bits`
                      : 'Not provided by engine'}
                  </strong>
                </div>
                <div className="kv-item">
                  <span>Entropy Rating</span>
                  <strong>{formatNotProvided(entropy?.strengthRating)}</strong>
                </div>
              </div>

              {ruleViolations.length > 0 ? (
                <div className="banner banner-error">
                  <h3>Rule Violations ({ruleViolations.length})</h3>
                  <ul>
                    {ruleViolations.map((violation, idx) => (
                      <li key={`${idx}-${violation}`}>{violation}</li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {criticalFindings.length > 0 ? (
                <div className="banner banner-warning">
                  <h3>Critical Security Findings ({criticalFindings.length})</h3>
                  <ul>
                    {criticalFindings.map((finding, idx) => (
                      <li key={`${idx}-${finding}`}>{finding}</li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {advisoryNotes.length > 0 ? (
                <div className="card-muted">
                  <h3>Advisory Notes</h3>
                  <ul>
                    {advisoryNotes.map((note, idx) => (
                      <li key={`${idx}-${note}`}>{note}</li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </div>

      {result ? (
        <div className="grid-2">
          <div className="card">
            <h3>Rule Compliance &amp; Character Composition</h3>
            {rules ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Status</th>
                      <th>Measured / Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.length ? (
                      <tr>
                        <td>Length</td>
                        <td>{rules.length.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          actual={rules.length.actual ?? 'n/a'}, min={rules.length.minLength ?? 'n/a'}, max={rules.length.maxLength ?? 'n/a'}
                        </td>
                      </tr>
                    ) : null}
                    {rules.uppercase ? (
                      <tr>
                        <td>Uppercase</td>
                        <td>{rules.uppercase.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          actual={rules.uppercase.actual ?? 'n/a'}, required={rules.uppercase.required ?? 'n/a'}
                        </td>
                      </tr>
                    ) : null}
                    {rules.lowercase ? (
                      <tr>
                        <td>Lowercase</td>
                        <td>{rules.lowercase.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          actual={rules.lowercase.actual ?? 'n/a'}, required={rules.lowercase.required ?? 'n/a'}
                        </td>
                      </tr>
                    ) : null}
                    {rules.digits ? (
                      <tr>
                        <td>Digits</td>
                        <td>{rules.digits.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          actual={rules.digits.actual ?? 'n/a'}, required={rules.digits.required ?? 'n/a'}
                        </td>
                      </tr>
                    ) : null}
                    {rules.special ? (
                      <tr>
                        <td>Special</td>
                        <td>{rules.special.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          actual={rules.special.actual ?? 'n/a'}, required={rules.special.required ?? 'n/a'}
                        </td>
                      </tr>
                    ) : null}
                    {rules.patterns ? (
                      <tr>
                        <td>Patterns</td>
                        <td>{rules.patterns.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          spaces={rules.patterns.spacesFound ?? 0}, seqViolation={formatNotProvided(rules.patterns.sequentialViolation)}, repeatViolation={formatNotProvided(rules.patterns.repeatedViolation)}
                        </td>
                      </tr>
                    ) : null}
                    {rules.blocklist ? (
                      <tr>
                        <td>Blocklist</td>
                        <td>{rules.blocklist.passed ? 'PASS' : 'FAIL'}</td>
                        <td>
                          status={rules.blocklist.status ?? 'n/a'}
                          {rules.blocklist.matchedWord ? ` (matched: ${rules.blocklist.matchedWord})` : ''}
                        </td>
                      </tr>
                    ) : null}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="card-muted">
                <p>Rule breakdown was not provided by engine.</p>
              </div>
            )}

            {composition ? (
              <div className="kv-grid">
                <div className="kv-item">
                  <span>Length / Unique</span>
                  <strong>
                    {composition.length ?? 'n/a'} / {composition.uniqueChars ?? 'n/a'}
                  </strong>
                </div>
                <div className="kv-item">
                  <span>Upper / Lower</span>
                  <strong>
                    {composition.uppercase ?? 'n/a'} / {composition.lowercase ?? 'n/a'}
                  </strong>
                </div>
                <div className="kv-item">
                  <span>Digits / Special</span>
                  <strong>
                    {composition.digits ?? 'n/a'} / {composition.special ?? 'n/a'}
                  </strong>
                </div>
                <div className="kv-item">
                  <span>Spaces</span>
                  <strong>{composition.spaces ?? 'n/a'}</strong>
                </div>
              </div>
            ) : null}
          </div>

          <div className="card">
            <h3>Dictionary, Leetspeak &amp; Bloom Filter Check</h3>
            {dictionary ? (
              <div className="kv-grid">
                <div className="kv-item">
                  <span>Blocklist Status</span>
                  <strong>{formatNotProvided(dictionary.blocklistStatus)}</strong>
                </div>
                <div className="kv-item">
                  <span>Compromised / Leetspeak</span>
                  <strong>
                    {formatNotProvided(dictionary.isCompromised)} /{' '}
                    {formatNotProvided(dictionary.isLeetspeakVariant)}
                  </strong>
                </div>
                <div className="kv-item">
                  <span>Match Category</span>
                  <strong>{formatNotProvided(dictionary.matchCategory)}</strong>
                </div>
                <div className="kv-item">
                  <span>Dictionary Terms</span>
                  <strong>{formatNotProvided(dictionary.totalDictionaryTerms)}</strong>
                </div>
              </div>
            ) : (
              <div className="card-muted">
                <p>Dictionary analysis was not provided by engine.</p>
              </div>
            )}

            {bloomCheck ? (
              <div className="card-muted">
                <h4>Bloom Filter Probe</h4>
                <p>
                  <strong>Status:</strong> <code>{formatNotProvided(bloomCheck.status)}</code> &middot;{' '}
                  {bloomCheck.diagnosticDetail ?? 'No diagnostic detail returned.'}
                </p>
                <div className="kv-grid">
                  <div className="kv-item">
                    <span>In Bloom / Exact Table</span>
                    <strong>
                      {formatNotProvided(bloomCheck.inBloomFilter)} /{' '}
                      {formatNotProvided(bloomCheck.inExactTable)}
                    </strong>
                  </div>
                  <div className="kv-item">
                    <span>Filter Geometry</span>
                    <strong>
                      m={formatNotProvided(bloomCheck.mBits)} bits, k={formatNotProvided(bloomCheck.k)}
                    </strong>
                  </div>
                  <div className="kv-item">
                    <span>Set Bits / Probes</span>
                    <strong>
                      {formatNotProvided(bloomCheck.setBitsCount)} /{' '}
                      {formatNotProvided(bloomCheck.probeCount)}
                    </strong>
                  </div>
                  <div className="kv-item">
                    <span>Hashes</span>
                    <strong>
                      <code>{bloomCheck.h1Hex ?? 'n/a'}</code>
                    </strong>
                  </div>
                </div>
              </div>
            ) : (
              <div className="card-muted">
                <p>Bloom filter probe metrics were not provided by engine.</p>
              </div>
            )}

            {patterns ? (
              <p className="hint">
                Pattern flags: repeated={formatStringArray(patterns.repeatedChars)}, sequential=
                {formatStringArray(patterns.sequentialChars)}, keyboard=
                {formatStringArray(patterns.keyboardPatterns)}
              </p>
            ) : null}
          </div>
        </div>
      ) : null}
    </section>
  );
}
