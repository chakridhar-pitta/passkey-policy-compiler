'use client';

import type { PipelineRunSummaryItem } from '@/lib/compiler/pipeline-client';

export interface RunHistorySectionProps {
  readonly runs: readonly PipelineRunSummaryItem[];
  readonly nextCursor: string | null;
  readonly hasLoadedOnce: boolean;
  readonly loading: boolean;
  readonly loadingMore: boolean;
  readonly selectedRunId: string | null;
  readonly openingRunId: string | null;
  readonly deletingRunId: string | null;
  readonly errorMessage: string | null;
  readonly onRefresh: () => void | Promise<void>;
  readonly onLoadMore: () => void | Promise<void>;
  readonly onOpenRun: (runId: string) => void | Promise<void>;
  readonly onDeleteRun: (runId: string) => void | Promise<void>;
}

export function RunHistorySection({
  runs,
  nextCursor,
  hasLoadedOnce,
  loading,
  loadingMore,
  selectedRunId,
  openingRunId,
  deletingRunId,
  errorMessage,
  onRefresh,
  onLoadMore,
  onOpenRun,
  onDeleteRun,
}: Readonly<RunHistorySectionProps>) {
  return (
    <section className="card">
      <h2>Pipeline Run History</h2>
      <p>
        Server-isolated compiler runs persisted in PostgreSQL with keyset pagination (
        <code>GET /compiler/api/pipeline/runs</code>). Open a run to restore its DSL and inspect
        stages, or delete orphaned runs cleanly.
      </p>

      <div className="actions-row" style={{ marginBlockEnd: '1rem' }}>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={loading || loadingMore}
          aria-busy={loading}
          onClick={() => void onRefresh()}
        >
          {loading ? 'Loading runs…' : hasLoadedOnce ? 'Refresh run history' : 'Load run history'}
        </button>
      </div>

      {errorMessage ? (
        <div className="banner banner-error" role="alert">
          <p>
            <strong>Run history error:</strong> {errorMessage}
          </p>
        </div>
      ) : null}

      {runs.length === 0 ? (
        <div className="card-muted">
          <p>
            {hasLoadedOnce
              ? 'No compiler runs recorded for your account yet.'
              : 'Click "Load run history" or open Logs/Password Test to fetch persisted runs.'}
          </p>
        </div>
      ) : (
        <div className="studio-stack">
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="run-history-caption"
            className="table-wrap"
          >
            <table>
              <caption id="run-history-caption">
                Showing {runs.length} persisted compiler runs
              </caption>
              <thead>
                <tr>
                  <th scope="col">Policy name</th>
                  <th scope="col">Run ID</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => {
                  const isActive = run.runId === selectedRunId;
                  const isOpening = openingRunId === run.runId;
                  const isDeleting = deletingRunId === run.runId;
                  const busyRow = isOpening || isDeleting;
                  return (
                    <tr key={run.runId}>
                      <th>
                        <strong>{run.policyName}</strong>{' '}
                        {isActive ? <span className="pill">Active</span> : null}
                      </th>
                      <td>
                        <code>{run.runId.slice(0, 8)}</code>
                      </td>
                      <td>
                        <span className="pill">
                          {run.ok
                            ? 'PASS'
                            : run.hitlRequired
                              ? 'HITL'
                              : `BLOCK (${run.blockedAt ?? 'pipeline'})`}
                        </span>
                      </td>
                      <td>
                        <code>{run.createdAt}</code>
                      </td>
                      <td>
                        <div className="actions-row" style={{ marginBlockStart: 0 }}>
                          <button
                            type="button"
                            className="btn btn-secondary"
                            disabled={busyRow}
                            onClick={() => void onOpenRun(run.runId)}
                          >
                            {isOpening ? 'Opening…' : 'Open run'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary"
                            disabled={busyRow}
                            onClick={() => void onDeleteRun(run.runId)}
                          >
                            {isDeleting ? 'Deleting…' : 'Delete run'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="actions-row">
            {nextCursor ? (
              <button
                type="button"
                className="btn btn-secondary"
                disabled={loadingMore || loading}
                aria-busy={loadingMore}
                onClick={() => void onLoadMore()}
              >
                {loadingMore ? 'Loading older runs…' : 'Load older runs'}
              </button>
            ) : hasLoadedOnce ? (
              <span className="hint">End of run history.</span>
            ) : null}
          </div>
        </div>
      )}
    </section>
  );
}
