'use client';

import { useId, useMemo, useState } from 'react';
import type { TestSuiteKind, TestSuiteStagePayload } from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import {
  buildTestResultsChartData,
  extractMaskedCaseInput,
  maskCaseDescription,
} from './test-results-mapper';
import {
  EmptyState,
  ErrorState,
  KpiTile,
  LoadingSkeleton,
  RawJsonDrawer,
  SectionCard,
  StatusBadge,
} from './ui';

export interface TestResultsSubPanelProps {
  readonly selectedRunId: string | null;
  readonly selectedSuite: TestSuiteKind;
  readonly stageState: StageSlotState<TestSuiteStagePayload>;
  readonly running: boolean;
  readonly runError: string | null;
  readonly onSelectSuite: (suite: TestSuiteKind) => void;
  readonly onRunSuite: (runId: string, suite: TestSuiteKind) => void | Promise<void>;
  readonly onRetryStage: () => void;
}

const PAGE_SIZE = 25;
const DONUT_RADIUS = 52;
const DONUT_CIRCUMFERENCE = 2 * Math.PI * DONUT_RADIUS;

export function TestResultsSubPanel({
  selectedRunId,
  selectedSuite,
  stageState,
  running,
  runError,
  onSelectSuite,
  onRunSuite,
  onRetryStage,
}: Readonly<TestResultsSubPanelProps>) {
  const searchInputId = useId();
  const tableCaptionId = useId();
  const [filterMode, setFilterMode] = useState<'all' | 'failed'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [page, setPage] = useState(1);

  const data = stageState.data;
  const chart = useMemo(
    () => buildTestResultsChartData(data, selectedSuite),
    [data, selectedSuite],
  );

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredCases = useMemo(() => {
    const cases = data?.cases ?? [];
    return cases.filter((tc) => {
      if (filterMode === 'failed' && tc.matched) {
        return false;
      }
      if (!normalizedQuery) {
        return true;
      }
      const maskedInput = extractMaskedCaseInput(tc);
      const maskedDesc = maskCaseDescription(tc.description);
      const reasons = tc.reasons?.join(' ') ?? '';
      return `${tc.id} ${tc.category} ${maskedInput} ${maskedDesc} ${tc.expectedOutcome} ${tc.actualVerdict} ${tc.actual ?? ''} ${reasons}`
        .toLowerCase()
        .includes(normalizedQuery);
    });
  }, [data, filterMode, normalizedQuery]);

  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="Select or compile a pipeline run first to execute or inspect the curated (72-case) or stress / known gaps (100-case) batch test suite."
        />
      </div>
    );
  }

  const totalPages = Math.max(1, Math.ceil(filteredCases.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageStart = (safePage - 1) * PAGE_SIZE;
  const pagedCases = filteredCases.slice(pageStart, pageStart + PAGE_SIZE);

  const denom = chart && chart.totalCases > 0 ? chart.totalCases : 0;
  const passedArc =
    chart && denom > 0 ? (chart.matchedCount / denom) * DONUT_CIRCUMFERENCE : 0;
  const failedArc =
    chart && denom > 0 ? (chart.mismatchCount / denom) * DONUT_CIRCUMFERENCE : 0;

  const isSuiteMismatch = Boolean(data?.suite && data.suite !== selectedSuite);

  return (
    <div className="logs-kit">
      <SectionCard
        title="Batch Test Suite"
        subtitle="POST /compiler/api/pipeline/test-suite · curated DSL 2.0 vs stress / known gaps"
        actions={
          <div className="logs-test-actions">
            <div
              id="test-suite-selector"
              className="logs-segmented"
              role="group"
              aria-label="Test suite selector"
            >
              <button
                type="button"
                className={`logs-chip${selectedSuite === 'curated' ? ' logs-chip-active' : ''}`}
                aria-pressed={selectedSuite === 'curated'}
                disabled={running}
                onClick={() => {
                  onSelectSuite('curated');
                  setPage(1);
                }}
              >
                Curated
              </button>
              <button
                type="button"
                className={`logs-chip${selectedSuite === 'stress' ? ' logs-chip-active' : ''}`}
                aria-pressed={selectedSuite === 'stress'}
                disabled={running}
                onClick={() => {
                  onSelectSuite('stress');
                  setPage(1);
                }}
              >
                Stress / known gaps
              </button>
            </div>
            <button
              type="button"
              className="logs-btn logs-btn-primary logs-btn-sm"
              disabled={running}
              aria-busy={running}
              onClick={() => void onRunSuite(selectedRunId, selectedSuite)}
            >
              {running ? 'Running batch suite…' : `Run ${selectedSuite} suite`}
            </button>
          </div>
        }
      >
        <div className="logs-test-runner-meta">
          <p className="logs-bloom-meta">
            {selectedSuite === 'curated'
              ? 'Curated DSL 2.0 suite (72 cases): tests length bounds, char classes, forbidden patterns, blacklist/Bloom, and engine strength tiers.'
              : 'Stress / known gaps suite (100 cases): retains historical WARN/legacy heuristic vectors so expected pass rate is 71/100 rather than masked.'}
          </p>
          {isSuiteMismatch ? (
            <p className="logs-test-callout" role="status">
              Currently displaying persisted{' '}
              <code>{data?.suiteLabel ?? data?.suite ?? 'curated'}</code> results. Click{' '}
              <strong>Run {selectedSuite} suite</strong> to execute the{' '}
              {selectedSuite === 'stress' ? 'Stress / known gaps' : 'Curated'} suite.
            </p>
          ) : null}
          {runError ? (
            <ErrorState title="Batch test execution failed" message={runError} />
          ) : null}
        </div>
      </SectionCard>

      {stageState.status === 'loading' ? (
        <LoadingSkeleton label="Loading persisted test_suite stage results…" rows={4} />
      ) : stageState.status === 'error' ? (
        <ErrorState
          title="Failed to load test_suite stage"
          message={stageState.message ?? 'Unknown test_suite stage error.'}
          onRetry={onRetryStage}
        />
      ) : !data || !chart ? (
        <EmptyState
          title="No persisted batch test results"
          description={`No test_suite stage results are stored for run ${selectedRunId} yet. Select Curated or Stress / known gaps and click Run ${selectedSuite} suite.`}
        />
      ) : (
        <>
          <section
            className={`logs-verdict-banner ${
              chart.isStress
                ? 'logs-verdict-warning'
                : data.mismatchCount === 0
                  ? 'logs-verdict-success'
                  : 'logs-verdict-danger'
            }`}
            role="status"
            aria-label="Test suite verdict summary"
          >
            <div className="logs-verdict-copy">
              <div className="logs-verdict-title-row">
                <StatusBadge
                  status={chart.honestSuiteLabel}
                  tone={chart.isStress ? 'warning' : data.mismatchCount === 0 ? 'success' : 'danger'}
                />
                <strong className="logs-verdict-title">
                  {data.matchedCount}/{data.totalCases} ({data.passRate}%)
                </strong>
                <span className="logs-bloom-meta">
                  Suite label: <code>{data.suiteLabel ?? data.suite ?? 'curated'}</code> &middot;{' '}
                  Mismatches: <code>{data.mismatchCount}</code> &middot; Duration:{' '}
                  <code>{data.durationMs} ms</code>
                </span>
              </div>
              {chart.isStress ? (
                <p className="logs-verdict-detail">
                  Honest label: Stress / known gaps — mismatches against strict legacy/heuristic
                  assumptions (e.g. WARN tier) are reported transparently as {data.matchedCount}/
                  {data.totalCases}.
                </p>
              ) : null}
            </div>
          </section>

          <div className="logs-kpi-grid" role="region" aria-label="Test suite KPI summary">
            <KpiTile
              label="Total cases"
              value={String(data.totalCases)}
              hint={`${chart.honestSuiteLabel} · ${data.durationMs} ms`}
            />
            <KpiTile
              label="Passed"
              value={String(data.matchedCount)}
              hint={`Accepted: ${data.acceptedCount} · Rejected: ${data.rejectedCount}`}
              accent="success"
            />
            <KpiTile
              label="Failed"
              value={String(data.mismatchCount)}
              hint="Expected vs actual mismatches"
              accent={data.mismatchCount > 0 ? (chart.isStress ? 'warning' : 'danger') : 'default'}
            />
            <KpiTile
              label="Pass rate"
              value={`${data.passRate}%`}
              hint={`${data.matchedCount}/${data.totalCases} matched`}
              accent={
                data.mismatchCount === 0 ? 'success' : chart.isStress ? 'warning' : 'danger'
              }
            />
          </div>

          <SectionCard
            title="Pass / Fail Breakdown"
            subtitle="Overall suite outcome split and per-category pass counts from real case results"
          >
            <div className="logs-test-charts-grid">
              <div className="logs-test-donut-panel">
                <svg
                  className="logs-test-donut-svg"
                  width={136}
                  height={136}
                  viewBox="0 0 136 136"
                  role="img"
                  aria-label={`Suite pass/fail donut: ${data.matchedCount} passed (${chart.passPct}%), ${data.mismatchCount} failed (${chart.failPct}%)`}
                >
                  <circle
                    cx={68}
                    cy={68}
                    r={DONUT_RADIUS}
                    fill="none"
                    stroke="#E2E8F0"
                    strokeWidth={16}
                  />
                  {passedArc > 0 ? (
                    <circle
                      cx={68}
                      cy={68}
                      r={DONUT_RADIUS}
                      fill="none"
                      stroke="#16A34A"
                      strokeWidth={16}
                      strokeDasharray={`${passedArc} ${DONUT_CIRCUMFERENCE}`}
                      transform="rotate(-90 68 68)"
                    />
                  ) : null}
                  {failedArc > 0 ? (
                    <circle
                      cx={68}
                      cy={68}
                      r={DONUT_RADIUS}
                      fill="none"
                      stroke="#DC2626"
                      strokeWidth={16}
                      strokeDasharray={`${failedArc} ${DONUT_CIRCUMFERENCE}`}
                      strokeDashoffset={-passedArc}
                      transform="rotate(-90 68 68)"
                    />
                  ) : null}
                  <text
                    x={68}
                    y={65}
                    textAnchor="middle"
                    fill="#0F172A"
                    fontSize={20}
                    fontWeight={700}
                  >
                    {data.passRate}%
                  </text>
                  <text
                    x={68}
                    y={84}
                    textAnchor="middle"
                    fill="#64748B"
                    fontSize={11}
                    fontWeight={600}
                  >
                    {data.matchedCount}/{data.totalCases}
                  </text>
                </svg>

                <ul className="logs-test-legend" aria-label="Outcome legend">
                  <li>
                    <span className="logs-legend-dot logs-legend-dot-pass" aria-hidden="true" />
                    <span>
                      Passed: <strong>{data.matchedCount}</strong> ({chart.passPct}%)
                    </span>
                  </li>
                  <li>
                    <span className="logs-legend-dot logs-legend-dot-fail" aria-hidden="true" />
                    <span>
                      Failed: <strong>{data.mismatchCount}</strong> ({chart.failPct}%)
                    </span>
                  </li>
                </ul>
              </div>

              {chart.categories.length > 0 ? (
                <div className="logs-test-cat-list" role="region" aria-label="Per-category breakdown">
                  {chart.categories.map((cat) => {
                    const barWidth = 220;
                    const passWidth = cat.total > 0 ? Math.round((cat.passed / cat.total) * barWidth) : 0;
                    const failWidth = cat.total > 0 ? barWidth - passWidth : 0;
                    return (
                      <div key={cat.category} className="logs-test-cat-row">
                        <span className="logs-test-cat-name">{cat.category}</span>
                        <svg
                          className="logs-test-cat-svg"
                          width={barWidth}
                          height={12}
                          viewBox={`0 0 ${barWidth} 12`}
                          role="img"
                          aria-label={`${cat.category}: ${cat.passed} passed, ${cat.failed} failed out of ${cat.total}`}
                        >
                          <rect x={0} y={1} width={barWidth} height={10} rx={5} fill="#E2E8F0" />
                          {passWidth > 0 ? (
                            <rect x={0} y={1} width={passWidth} height={10} rx={5} fill="#16A34A" />
                          ) : null}
                          {failWidth > 0 ? (
                            <rect
                              x={passWidth}
                              y={1}
                              width={failWidth}
                              height={10}
                              rx={passWidth > 0 ? 0 : 5}
                              fill="#DC2626"
                            />
                          ) : null}
                        </svg>
                        <span className="logs-test-cat-count">
                          {cat.passed}/{cat.total}
                        </span>
                      </div>
                    );
                  })}
                </div>
              ) : null}
            </div>
          </SectionCard>

          <SectionCard
            title="Test Cases"
            subtitle={`Showing ${filteredCases.length} of ${data.cases.length} cases · candidate inputs masked for safety`}
          >
            <div className="logs-bloom-stack">
              <div className="logs-toolbar">
                <div className="logs-chip-group" role="group" aria-label="Filter test cases by outcome">
                  <button
                    type="button"
                    className={`logs-chip${filterMode === 'all' ? ' logs-chip-active' : ''}`}
                    aria-pressed={filterMode === 'all'}
                    onClick={() => {
                      setFilterMode('all');
                      setPage(1);
                    }}
                  >
                    All ({data.cases.length})
                  </button>
                  <button
                    type="button"
                    className={`logs-chip${filterMode === 'failed' ? ' logs-chip-active' : ''}`}
                    aria-pressed={filterMode === 'failed'}
                    onClick={() => {
                      setFilterMode('failed');
                      setPage(1);
                    }}
                  >
                    Failed only ({data.mismatchCount})
                  </button>
                </div>

                <div className="logs-search-wrap">
                  <label className="logs-sr-only" htmlFor={searchInputId}>
                    Search test cases
                  </label>
                  <input
                    id={searchInputId}
                    type="search"
                    className="logs-search-input"
                    value={searchQuery}
                    onChange={(event) => {
                      setSearchQuery(event.target.value);
                      setPage(1);
                    }}
                    placeholder="Search ID, category, input, or reasons…"
                    aria-label="Search test cases"
                  />
                </div>
              </div>

              {pagedCases.length === 0 ? (
                <EmptyState
                  title="No matching test cases"
                  description="No test cases match the active filter or search query."
                  action={
                    <button
                      type="button"
                      className="logs-btn logs-btn-secondary logs-btn-sm"
                      onClick={() => {
                        setFilterMode('all');
                        setSearchQuery('');
                        setPage(1);
                      }}
                    >
                      Reset filters
                    </button>
                  }
                />
              ) : (
                <>
                  <div
                    tabIndex={0}
                    role="region"
                    aria-labelledby={tableCaptionId}
                    className="logs-table-wrap"
                  >
                    <table className="logs-table">
                      <caption id={tableCaptionId} className="logs-sr-only">
                        Test suite case results ({pagedCases.length} shown on page {safePage} of{' '}
                        {totalPages})
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Category</th>
                          <th scope="col">Password / Input</th>
                          <th scope="col">Expected</th>
                          <th scope="col">Actual</th>
                          <th scope="col">Result</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pagedCases.map((tc) => {
                          const maskedInput = extractMaskedCaseInput(tc);
                          const maskedDesc = maskCaseDescription(tc.description);
                          const detailText =
                            tc.reasons && tc.reasons.length > 0
                              ? tc.reasons.join('; ')
                              : (tc.actual ?? 'None');
                          return (
                            <tr key={tc.id}>
                              <td>
                                <code>{tc.id}</code>
                              </td>
                              <td>{tc.category}</td>
                              <td>
                                <code>{maskedInput}</code>
                                {maskedDesc && maskedDesc !== maskedInput ? (
                                  <div className="logs-bloom-meta">{maskedDesc}</div>
                                ) : null}
                              </td>
                              <td>
                                <code>{tc.expectedOutcome}</code>
                              </td>
                              <td>
                                <code>{tc.actualVerdict}</code>
                                <div className="logs-bloom-meta">{detailText}</div>
                              </td>
                              <td>
                                <StatusBadge status={tc.matched ? 'PASS' : 'FAIL'} />
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {totalPages > 1 ? (
                    <div className="logs-code-footer" role="navigation" aria-label="Test cases pagination">
                      <span className="logs-bloom-meta">
                        Page {safePage} of {totalPages} &middot; Showing {pageStart + 1}–
                        {Math.min(pageStart + PAGE_SIZE, filteredCases.length)} of{' '}
                        {filteredCases.length}
                      </span>
                      <div className="logs-chip-group">
                        <button
                          type="button"
                          className="logs-btn logs-btn-secondary logs-btn-sm"
                          disabled={safePage <= 1}
                          onClick={() => setPage((p) => Math.max(1, p - 1))}
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          className="logs-btn logs-btn-secondary logs-btn-sm"
                          disabled={safePage >= totalPages}
                          onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  ) : null}
                </>
              )}
            </div>
          </SectionCard>

          <RawJsonDrawer data={data} title="View raw JSON" />
        </>
      )}
    </div>
  );
}
