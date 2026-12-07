'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  type BenchmarkJobDto,
  type BenchmarkResultRowDto,
  type BenchmarkResultStatus,
  computeBenchmarkPollDelayMs,
  fetchBenchmarkJob,
  isActiveBenchmarkStatus,
} from '@/lib/compiler/pipeline-client';

export type BenchmarkRiskMatchFilter = 'all' | 'matched' | 'mismatched';

export interface BenchmarkPollHandle {
  stop: () => void;
}

export function startBenchmarkBackoffPolling(opts: {
  readonly pollFn: () => Promise<BenchmarkJobDto | null>;
  readonly onUpdate: (job: BenchmarkJobDto) => void;
  readonly onTerminal?: (job: BenchmarkJobDto) => void;
  readonly initialDelayMs?: number;
  readonly maxDelayMs?: number;
  readonly setTimeoutFn?: typeof setTimeout;
  readonly clearTimeoutFn?: typeof clearTimeout;
}): BenchmarkPollHandle {
  const initialDelayMs = opts.initialDelayMs ?? 800;
  const maxDelayMs = opts.maxDelayMs ?? 8000;
  const setTimer = opts.setTimeoutFn ?? setTimeout;
  const clearTimer = opts.clearTimeoutFn ?? clearTimeout;

  let stopped = false;
  let attempt = 0;
  let timerId: ReturnType<typeof setTimeout> | null = null;

  const scheduleNext = (): void => {
    if (stopped) {
      return;
    }
    const delayMs = computeBenchmarkPollDelayMs(attempt, initialDelayMs, maxDelayMs);
    attempt += 1;
    timerId = setTimer(() => {
      void tick();
    }, delayMs);
  };

  const tick = async (): Promise<void> => {
    if (stopped) {
      return;
    }
    try {
      const updated = await opts.pollFn();
      if (stopped) {
        return;
      }
      if (updated) {
        opts.onUpdate(updated);
        if (!isActiveBenchmarkStatus(updated.status)) {
          stopped = true;
          opts.onTerminal?.(updated);
          return;
        }
      }
    } catch {
      // Backoff continues automatically until stopped or unmounted.
    }
    scheduleNext();
  };

  scheduleNext();

  return {
    stop: () => {
      stopped = true;
      if (timerId !== null) {
        clearTimer(timerId);
        timerId = null;
      }
    },
  };
}

export interface BenchmarkTabPanelProps {
  readonly jobs: readonly BenchmarkJobDto[];
  readonly jobsLoading: boolean;
  readonly selectedJobId: string | null;
  readonly selectedJob: BenchmarkJobDto | null;
  readonly results: readonly BenchmarkResultRowDto[];
  readonly resultsLoading: boolean;
  readonly statusFilter: BenchmarkResultStatus | null;
  readonly actionBusy: boolean;
  readonly errorMessage: string | null;
  readonly onRefreshJobs: () => void | Promise<void>;
  readonly onStartJob: () => void | Promise<void>;
  readonly onSelectJob: (jobId: string) => void;
  readonly onJobPolled: (job: BenchmarkJobDto) => void;
  readonly onLoadResults: (jobId: string, status: BenchmarkResultStatus | null) => void | Promise<void>;
  readonly onCancelJob: (jobId: string) => void | Promise<void>;
  readonly onDeleteJob: (jobId: string) => void | Promise<void>;
}

export function BenchmarkTabPanel({
  jobs,
  jobsLoading,
  selectedJobId,
  selectedJob,
  results,
  resultsLoading,
  statusFilter,
  actionBusy,
  errorMessage,
  onRefreshJobs,
  onStartJob,
  onSelectJob,
  onJobPolled,
  onLoadResults,
  onCancelJob,
  onDeleteJob,
}: Readonly<BenchmarkTabPanelProps>) {
  const [riskFilter, setRiskFilter] = useState<BenchmarkRiskMatchFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const activeJobRunning = isActiveBenchmarkStatus(selectedJob?.status);
  const pollJobId = activeJobRunning ? (selectedJob?.jobId ?? null) : null;

  useEffect(() => {
    if (!pollJobId) {
      return;
    }
    const handle = startBenchmarkBackoffPolling({
      pollFn: async () => {
        const res = await fetchBenchmarkJob(pollJobId);
        return res.ok ? res.data.job : null;
      },
      onUpdate: (job) => {
        onJobPolled(job);
      },
      onTerminal: (job) => {
        void onLoadResults(job.jobId, statusFilter);
      },
    });
    return () => {
      handle.stop();
    };
  }, [pollJobId, statusFilter, onJobPolled, onLoadResults]);

  const categories = useMemo(() => {
    const unique = new Set<string>();
    for (const row of results) {
      unique.add(row.category);
    }
    return Array.from(unique).sort();
  }, [results]);

  const filteredResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return results.filter((row) => {
      if (riskFilter === 'matched' && !row.riskMatch) return false;
      if (riskFilter === 'mismatched' && row.riskMatch) return false;
      if (categoryFilter !== 'all' && row.category !== categoryFilter) return false;
      if (
        q.length > 0 &&
        !row.scenarioId.toLowerCase().includes(q) &&
        !row.category.toLowerCase().includes(q) &&
        !row.reason.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [results, riskFilter, categoryFilter, searchQuery]);

  const summary = selectedJob?.summary ?? null;
  const anyActiveJobInList = jobs.some((j) => isActiveBenchmarkStatus(j.status));

  return (
    <section
      id="panel-benchmark"
      role="tabpanel"
      aria-labelledby="tab-benchmark"
      className="studio-stack"
    >
      <div className="card">
        <h2>55-Scenario Security &amp; Robustness Benchmark</h2>
        <p>
          Runs all 55 benchmark scenarios asynchronously via{' '}
          <code>/compiler/api/pipeline/benchmark/jobs</code> with exponential backoff polling,
          per-user history, cancellation, and separate verdict vs. guard risk tracking.
        </p>

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-primary"
            disabled={actionBusy || activeJobRunning || anyActiveJobInList}
            aria-busy={actionBusy}
            onClick={() => void onStartJob()}
          >
            {activeJobRunning || anyActiveJobInList
              ? 'Benchmark job running…'
              : 'Start 55-Scenario Benchmark'}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={jobsLoading || actionBusy}
            onClick={() => void onRefreshJobs()}
          >
            {jobsLoading ? 'Refreshing jobs…' : 'Refresh jobs'}
          </button>
          {selectedJob && activeJobRunning ? (
            <button
              type="button"
              className="btn btn-secondary"
              disabled={actionBusy}
              onClick={() => void onCancelJob(selectedJob.jobId)}
            >
              Cancel active job
            </button>
          ) : null}
          {selectedJob && !activeJobRunning ? (
            <button
              type="button"
              className="btn btn-secondary"
              disabled={actionBusy}
              onClick={() => void onDeleteJob(selectedJob.jobId)}
            >
              Delete job
            </button>
          ) : null}
        </div>

        <div className="field">
          <label htmlFor="benchmark-job-select">Benchmark job history</label>
          <select
            id="benchmark-job-select"
            disabled={jobsLoading || jobs.length === 0}
            value={selectedJobId ?? ''}
            onChange={(e) => {
              if (e.target.value) {
                onSelectJob(e.target.value);
              }
            }}
          >
            {jobs.length === 0 ? <option value="">No benchmark jobs yet</option> : null}
            {jobs.map((job) => (
              <option key={job.jobId} value={job.jobId}>
                {job.jobId.slice(0, 8)} — {job.status} ({job.completedCount}/{job.totalCount},{' '}
                {job.progressPct}%)
              </option>
            ))}
          </select>
        </div>

        {errorMessage ? (
          <div className="banner banner-error" role="alert">
            <p>
              <strong>Benchmark request error:</strong> {errorMessage}
            </p>
          </div>
        ) : null}

        {!selectedJob && !jobsLoading ? (
          <div className="card-muted">
            <p>
              No benchmark run selected. Click <strong>Start 55-Scenario Benchmark</strong> to queue
              a background job against the native C++ compiler pipeline.
            </p>
          </div>
        ) : null}

        {selectedJob ? (
          <div className="studio-stack">
            <div
              className={`banner ${
                selectedJob.status === 'succeeded'
                  ? 'banner-success'
                  : activeJobRunning
                    ? 'banner-warning'
                    : 'banner-error'
              }`}
              role="status"
            >
              <p>
                <strong>Job {selectedJob.jobId.slice(0, 8)}:</strong>{' '}
                <code>{selectedJob.status}</code> &middot; Progress:{' '}
                <code>
                  {selectedJob.completedCount}/{selectedJob.totalCount} ({selectedJob.progressPct}%)
                </code>
                {activeJobRunning ? ' — polling with exponential backoff' : ''}
              </p>
              {selectedJob.errorCode ? (
                <p className="hint">
                  Error code: <code>{selectedJob.errorCode}</code>
                </p>
              ) : null}
            </div>

            {summary ? (
              <div className="studio-stack">
                <div className="kv-grid">
                  <div className="kv-item">
                    <span>Passed (Verdict Match)</span>
                    <strong>{summary.passed}</strong>
                  </div>
                  <div className="kv-item">
                    <span>Failed (Verdict Mismatch)</span>
                    <strong>{summary.failed}</strong>
                  </div>
                  <div className="kv-item">
                    <span>Skipped (Unsupported Route)</span>
                    <strong>{summary.skipped}</strong>
                  </div>
                  <div className="kv-item">
                    <span>Execution Errors</span>
                    <strong>{summary.error}</strong>
                  </div>
                  <div className="kv-item">
                    <span>Verdict Pass Rate</span>
                    <strong>
                      {typeof summary.passRatePct === 'number'
                        ? `${summary.passRatePct}%`
                        : 'Not provided'}
                    </strong>
                  </div>
                  <div className="kv-item">
                    <span>Total / Avg Duration</span>
                    <strong>
                      {summary.totalDurationMs ?? 0} ms /{' '}
                      {typeof summary.avgDurationMs === 'number'
                        ? `${summary.avgDurationMs.toFixed(2)} ms`
                        : 'n/a'}
                    </strong>
                  </div>
                </div>

                <div className="card-muted">
                  <h3>Guard Risk Alignment (Reported Separately from Verdict Pass/Fail)</h3>
                  <dl className="kv-grid">
                    <div>
                      <dt>risk_match = true</dt>
                      <dd>{summary.riskMatchCount ?? 'Not provided'}</dd>
                    </div>
                    <div>
                      <dt>risk_match = false</dt>
                      <dd>{summary.riskMismatchCount ?? 'Not provided'}</dd>
                    </div>
                  </dl>
                  <p className="hint">
                    Status (passed/failed) is determined solely by expected vs. actual verdict. Blocks
                    caught downstream at lex/parse/semantic set actualRisk=null and risk_match=false.
                  </p>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>

      {selectedJob ? (
        <div className="card">
          <h3>Scenario Results</h3>

          <div className="actions-row">
            <div className="field inline-field">
              <label htmlFor="bench-status-filter">Status filter (API)</label>
              <select
                id="bench-status-filter"
                disabled={resultsLoading}
                value={statusFilter ?? 'all'}
                onChange={(e) => {
                  const next = e.target.value === 'all' ? null : (e.target.value as BenchmarkResultStatus);
                  void onLoadResults(selectedJob.jobId, next);
                }}
              >
                <option value="all">All statuses</option>
                <option value="passed">Passed</option>
                <option value="failed">Failed</option>
                <option value="skipped">Skipped</option>
                <option value="error">Error</option>
              </select>
            </div>

            <div className="field inline-field">
              <label htmlFor="bench-risk-filter">risk_match filter</label>
              <select
                id="bench-risk-filter"
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value as BenchmarkRiskMatchFilter)}
              >
                <option value="all">All risk_match states</option>
                <option value="matched">risk_match = true</option>
                <option value="mismatched">risk_match = false</option>
              </select>
            </div>

            <div className="field inline-field">
              <label htmlFor="bench-category-filter">Category filter</label>
              <select
                id="bench-category-filter"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
              >
                <option value="all">All categories</option>
                {categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="field">
            <label htmlFor="bench-search">Search scenario ID or reason</label>
            <input
              id="bench-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by BENCH-011, semantic, etc."
            />
          </div>

          {resultsLoading ? (
            <div className="card-muted" role="status" aria-busy="true">
              <p>Loading benchmark scenario results…</p>
            </div>
          ) : filteredResults.length === 0 ? (
            <div className="card-muted">
              <p>No benchmark results match the active filters.</p>
            </div>
          ) : (
            <div
              tabIndex={0}
              role="region"
              aria-labelledby="benchmark-results-caption"
              className="table-wrap"
            >
              <table>
                <caption id="benchmark-results-caption">
                  Showing {filteredResults.length} of {results.length} loaded benchmark rows
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Scenario</th>
                    <th scope="col">Category</th>
                    <th scope="col">Route</th>
                    <th scope="col">Status</th>
                    <th scope="col">Verdict (Exp / Act)</th>
                    <th scope="col">Blocked At</th>
                    <th scope="col">risk_match</th>
                    <th scope="col">Risk (Exp / Act)</th>
                    <th scope="col">Duration</th>
                    <th scope="col">Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredResults.map((row) => (
                    <tr key={row.scenarioId}>
                      <th>
                        <code>{row.scenarioId}</code>
                      </th>
                      <td>{row.category}</td>
                      <td>
                        <code>{row.route}</code>
                      </td>
                      <td>
                        <span className="pill">{row.status}</span>
                      </td>
                      <td>
                        <code>{row.expectedVerdict}</code> /{' '}
                        <code>{row.actualVerdict ?? 'null'}</code>
                      </td>
                      <td>{row.blockedAt ?? 'none'}</td>
                      <td>
                        <span className="pill">{row.riskMatch ? 'MATCH' : 'MISMATCH'}</span>
                      </td>
                      <td>
                        {row.expectedRisk ?? 'null'} / {row.actualRisk ?? 'null'}
                      </td>
                      <td>{row.durationMs} ms</td>
                      <td>{row.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </section>
  );
}
