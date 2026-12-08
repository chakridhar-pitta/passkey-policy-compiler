'use client';

import { useId, useMemo, useState } from 'react';
import type {
  AuditStagePayload,
  GuardStageResult,
  PipelineEvaluateResponse,
} from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import { buildSecuritySummary, type SecuritySeverity } from './security-mapper';
import {
  EmptyState,
  ErrorState,
  KpiTile,
  LoadingSkeleton,
  RawJsonDrawer,
  SectionCard,
  StatusBadge,
} from './ui';

export interface SecuritySubPanelProps {
  readonly selectedRunId: string | null;
  readonly guardState: StageSlotState<GuardStageResult>;
  readonly auditState: StageSlotState<AuditStagePayload>;
  readonly latestEvaluate: PipelineEvaluateResponse | null;
  readonly onRetry: () => void;
}

const MISSING_TEXT = 'Not provided by engine';
const DETAIL_TRUNCATE_LIMIT = 96;
const SEVERITY_CHIPS: readonly ('ALL' | SecuritySeverity)[] = [
  'ALL',
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
];

export function SecuritySubPanel({
  selectedRunId,
  guardState,
  auditState,
  latestEvaluate,
  onRetry,
}: Readonly<SecuritySubPanelProps>) {
  const searchInputId = useId();
  const [severityFilter, setSeverityFilter] = useState<'ALL' | SecuritySeverity>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedIds, setExpandedIds] = useState<Readonly<Record<string, boolean>>>({});

  const guard = guardState.data;
  const audit = auditState.data;
  const matchingEvaluate =
    latestEvaluate && latestEvaluate.runId === selectedRunId ? latestEvaluate : null;

  const summary = useMemo(
    () =>
      buildSecuritySummary({
        guard,
        audit,
        evaluate: matchingEvaluate,
      }),
    [guard, audit, matchingEvaluate],
  );

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredFindings = useMemo(() => {
    return summary.findings.filter((item) => {
      if (severityFilter !== 'ALL' && item.severity !== severityFilter) {
        return false;
      }
      if (!normalizedQuery) {
        return true;
      }
      return `${item.category} ${item.severity} ${item.detail} ${item.sourceStage}`
        .toLowerCase()
        .includes(normalizedQuery);
    });
  }, [summary.findings, severityFilter, normalizedQuery]);

  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="Select or compile a pipeline run first to inspect the input security guard and static code audit stages."
        />
      </div>
    );
  }

  const bothLoading =
    (guardState.status === 'idle' || guardState.status === 'loading') &&
    (auditState.status === 'idle' || auditState.status === 'loading');

  if (bothLoading) {
    return (
      <div className="logs-kit">
        <LoadingSkeleton label={`Loading security gates for run ${selectedRunId}…`} rows={4} />
      </div>
    );
  }

  const maxCategoryCount = summary.findingsByCategory.reduce<number>(
    (max, item) => (item.count > max ? item.count : max),
    1,
  );
  const svgChartHeight = Math.max(44, summary.findingsByCategory.length * 32 + 12);

  const rawSecurityPayload = {
    runId: selectedRunId,
    guard: guard ?? MISSING_TEXT,
    audit: audit ?? MISSING_TEXT,
    ...(matchingEvaluate ? { evaluate: matchingEvaluate } : {}),
  };

  return (
    <div className="logs-kit">
      {guardState.status === 'error' ? (
        <ErrorState
          title="Failed to load Guard stage:"
          message={guardState.message ?? 'Unexpected server error.'}
          onRetry={onRetry}
        />
      ) : null}

      {guardState.status === 'unavailable' ? (
        <EmptyState
          title="Input Guard Unavailable"
          description={`Not provided by engine: ${guardState.message ?? 'Guard stage was not recorded for this run.'}`}
        />
      ) : null}

      {auditState.status === 'error' ? (
        <ErrorState
          title="Failed to load Audit stage:"
          message={auditState.message ?? 'Unexpected server error.'}
          onRetry={onRetry}
        />
      ) : null}

      <div
        className={`logs-verdict-banner logs-verdict-${summary.verdictTone}`}
        role="region"
        aria-label="Security gate verdict"
      >
        <div className="logs-verdict-copy">
          <div className="logs-verdict-title-row">
            <StatusBadge status={summary.verdictStatus} />
            <strong className="logs-verdict-title">{summary.verdictTitle}</strong>
          </div>
          <p className="logs-verdict-detail">{summary.verdictDetail}</p>
        </div>
      </div>

      <div className="logs-kpi-grid" role="region" aria-label="Security summary metrics">
        <KpiTile
          label="Detections"
          value={String(summary.detectionsCount)}
          hint={
            summary.detectionsCount === 0
              ? 'Zero threats or failed invariants'
              : `${summary.detectionsCount} finding(s) flagged`
          }
          accent={summary.detectionsCount === 0 ? 'success' : 'danger'}
        />
        <KpiTile
          label="Highest Risk"
          value={summary.highestRiskLabel ?? MISSING_TEXT}
          status={summary.highestRiskLabel ?? undefined}
          hint={guard?.categoryName ?? 'Input Guard classification'}
          accent={
            summary.highestRiskLabel === 'CRITICAL' || summary.highestRiskLabel === 'HIGH'
              ? 'danger'
              : summary.highestRiskLabel === 'MEDIUM'
                ? 'warning'
                : 'success'
          }
        />
        <KpiTile
          label="Gate #1 (Input Guard)"
          value={summary.guardDecision ?? MISSING_TEXT}
          status={summary.guardDecision ?? undefined}
          hint={guard?.mitigationAction ?? 'Pre-lexical threat check'}
          accent={summary.guardDecision === 'BLOCK' ? 'danger' : 'info'}
        />
        <KpiTile
          label="Gate #2 (Code Audit)"
          value={summary.auditDecision ?? MISSING_TEXT}
          status={summary.auditDecision ?? undefined}
          hint={
            summary.auditTotalCount !== null && summary.auditPassedCount !== null
              ? `${summary.auditPassedCount} / ${summary.auditTotalCount} invariants passed`
              : MISSING_TEXT
          }
          accent={summary.auditDecision === 'REJECT' ? 'danger' : 'success'}
        />
      </div>

      {summary.findingsByCategory.length > 0 ? (
        <SectionCard
          title="Findings by category"
          subtitle="Distribution of flagged security findings across real stage reports"
        >
          <svg
            className="logs-sec-chart"
            viewBox={`0 0 520 ${svgChartHeight}`}
            width="100%"
            height={svgChartHeight}
            role="img"
            aria-label="Bar chart of security findings by category"
          >
            {summary.findingsByCategory.map((item, idx) => {
              const y = 8 + idx * 32;
              const barWidth = Math.max(16, Math.round((item.count / maxCategoryCount) * 260));
              return (
                <g key={item.category} transform={`translate(0, ${y})`}>
                  <text
                    x="0"
                    y="17"
                    fontSize="12"
                    fontWeight="600"
                    fontFamily="system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
                    fill="#0F172A"
                  >
                    {item.category.length > 26
                      ? `${item.category.slice(0, 25)}…`
                      : item.category}
                  </text>
                  <rect x="200" y="4" width="260" height="18" rx="4" fill="#F1F5F9" />
                  <rect x="200" y="4" width={barWidth} height="18" rx="4" fill="#DC2626" />
                  <text
                    x="472"
                    y="17"
                    fontSize="12"
                    fontWeight="700"
                    fontFamily="ui-monospace, Consolas, monospace"
                    fill="#0F172A"
                  >
                    {item.count}
                  </text>
                </g>
              );
            })}
          </svg>
        </SectionCard>
      ) : null}

      <SectionCard
        title={`Security Findings (${summary.findings.length})`}
        subtitle="Combined detections from Input Guard, Gate #2 Code Audit, and Runtime Evaluation"
        actions={
          summary.findings.length > 0 ? (
            <div className="logs-toolbar">
              <div className="logs-chip-group" role="group" aria-label="Filter findings by severity">
                {SEVERITY_CHIPS.map((sev) => {
                  const count =
                    sev === 'ALL'
                      ? summary.findings.length
                      : summary.findings.filter((f) => f.severity === sev).length;
                  const isActive = severityFilter === sev;
                  return (
                    <button
                      key={sev}
                      type="button"
                      className={`logs-chip${isActive ? ' logs-chip-active' : ''}`}
                      aria-pressed={isActive}
                      onClick={() => setSeverityFilter(sev)}
                    >
                      {sev === 'ALL' ? `All (${count})` : `${sev} (${count})`}
                    </button>
                  );
                })}
              </div>
              <div className="logs-search-wrap">
                <label htmlFor={searchInputId} className="logs-sr-only">
                  Search security findings
                </label>
                <input
                  id={searchInputId}
                  type="search"
                  className="logs-search-input"
                  aria-label="Search security findings"
                  placeholder="Search category, severity, detail…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </div>
            </div>
          ) : undefined
        }
      >
        {summary.findings.length === 0 ? (
          <EmptyState
            title="No findings"
            description="No adversarial detections, failed Gate #2 invariants, or runtime critical findings were reported for this run."
          />
        ) : filteredFindings.length === 0 ? (
          <EmptyState
            title="No matching findings"
            description="No findings match the active severity filter or search query."
          />
        ) : (
          <div
            className="logs-table-wrap"
            tabIndex={0}
            role="region"
            aria-label="Security findings table"
          >
            <table className="logs-table">
              <thead>
                <tr>
                  <th scope="col">Category</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Detail</th>
                  <th scope="col">Source stage</th>
                </tr>
              </thead>
              <tbody>
                {filteredFindings.map((item) => {
                  const isLong = item.detail.length > DETAIL_TRUNCATE_LIMIT;
                  const isExpanded = Boolean(expandedIds[item.id]);
                  return (
                    <tr key={item.id}>
                      <td>
                        <code>{item.category}</code>
                      </td>
                      <td>
                        <StatusBadge status={item.severity} />
                      </td>
                      <td>
                        <p
                          className={`logs-evidence-text${
                            isLong && !isExpanded ? ' logs-evidence-clamped' : ''
                          }`}
                        >
                          {item.detail}
                        </p>
                        {isLong ? (
                          <button
                            type="button"
                            className="logs-inline-toggle"
                            aria-expanded={isExpanded}
                            onClick={() =>
                              setExpandedIds((prev) => ({
                                ...prev,
                                [item.id]: !prev[item.id],
                              }))
                            }
                          >
                            {isExpanded ? 'Show less' : 'Show more'}
                          </button>
                        ) : null}
                      </td>
                      <td>
                        <code>{item.sourceStage}</code>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Gate #2 Static Audit Invariants"
        subtitle="Verified security properties of the synthesized C++ validator"
      >
        {auditState.status === 'unavailable' ? (
          <EmptyState
            title="Gate #2 Audit Unavailable"
            description={`Not provided by engine: ${auditState.message ?? 'Audit stage did not execute or was not recorded for this run.'}`}
          />
        ) : audit?.checklist && audit.checklist.length > 0 ? (
          <div
            className="logs-table-wrap"
            tabIndex={0}
            role="region"
            aria-label="Gate 2 static audit checklist"
          >
            <table className="logs-table">
              <thead>
                <tr>
                  <th scope="col">Invariant</th>
                  <th scope="col">Status</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody>
                {audit.checklist.map((row, idx) => (
                  <tr key={`${idx}-${row.name}`}>
                    <td>{row.name}</td>
                    <td>
                      <StatusBadge status={row.passed ? 'PASS' : 'FAIL'} />
                    </td>
                    <td>{row.detail || MISSING_TEXT}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title="No audit checklist" description={MISSING_TEXT} />
        )}
      </SectionCard>

      <SectionCard
        title="Latest Runtime Evaluation Findings"
        subtitle="Optional runtime password evaluation status for this run"
      >
        {matchingEvaluate ? (
          <div className="logs-ir-summary">
            <div>
              <span className="logs-ir-metric-label">Verdict</span>
              <div className="logs-ir-metric-val">
                <StatusBadge status={matchingEvaluate.verdict} />
              </div>
            </div>
            <div>
              <span className="logs-ir-metric-label">Security Approved</span>
              <div className="logs-ir-metric-val">
                {matchingEvaluate.securityApproved === undefined
                  ? MISSING_TEXT
                  : matchingEvaluate.securityApproved
                    ? 'Yes'
                    : 'No'}
              </div>
            </div>
            <div>
              <span className="logs-ir-metric-label">Strength Tier</span>
              <div className="logs-ir-metric-val">{matchingEvaluate.tier ?? MISSING_TEXT}</div>
            </div>
          </div>
        ) : (
          <EmptyState
            title="No runtime evaluation recorded"
            description="Not provided by engine: run an evaluation in the Password Test tab to display password-specific security findings for this run."
          />
        )}
      </SectionCard>

      <RawJsonDrawer data={rawSecurityPayload} title="View raw JSON" />
    </div>
  );
}
