'use client';

import { useId, useMemo, useState } from 'react';
import {
  parseLineColumnInfo,
  type PipelineRunSummaryItem,
  type PipelineTelemetryItem,
} from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import {
  EmptyState,
  ErrorState,
  KpiTile,
  LoadingSkeleton,
  RawJsonDrawer,
  resolveStatusTone,
  SectionCard,
  StatusBadge,
} from './ui';

export interface TelemetrySubPanelProps {
  readonly selectedRunId: string | null;
  readonly selectedRun: PipelineRunSummaryItem | null;
  readonly telemetryState: StageSlotState<readonly PipelineTelemetryItem[]>;
  readonly onRetry: () => void;
}

const ISSUE_STATUS_SET = new Set([
  'BLOCK',
  'BLOCKED',
  'REJECT',
  'FAIL',
  'FAILED',
  'HALTED',
  'ATTACK_BLOCKED',
  'NEEDS_HUMAN',
  'DISCREPANCY',
  'ERROR',
]);

interface AgentSlotDef {
  readonly index: number;
  readonly agentId: string;
  readonly aliases: readonly string[];
  readonly label: string;
  readonly durationKey: string;
}

const PIPELINE_AGENTS: readonly AgentSlotDef[] = [
  {
    index: 0,
    agentId: 'AGENT-00-INPUT-GUARD',
    aliases: ['AGENT-00-INPUT-GUARD'],
    label: 'Input Guard',
    durationKey: 'guard',
  },
  {
    index: 1,
    agentId: 'AGENT-01-LEXER',
    aliases: ['AGENT-01-LEXER'],
    label: 'Lexer',
    durationKey: 'lex',
  },
  {
    index: 2,
    agentId: 'AGENT-02-SYNTAX',
    aliases: ['AGENT-02-SYNTAX'],
    label: 'Syntax Parser',
    durationKey: 'parse',
  },
  {
    index: 3,
    agentId: 'AGENT-03-SEMANTIC',
    aliases: ['AGENT-03-SEMANTIC'],
    label: 'Semantic Gate',
    durationKey: 'semantic',
  },
  {
    index: 4,
    agentId: 'AGENT-04-POLICY-IR',
    aliases: ['AGENT-04-POLICY-IR'],
    label: 'Policy IR & DFA',
    durationKey: 'ir',
  },
  {
    index: 5,
    agentId: 'AGENT-05-SECURE-CODEGEN',
    aliases: ['AGENT-05-SECURE-CODEGEN', 'AGENT-05-BREACH-FILTER-SYNTHESIZER'],
    label: 'Secure Codegen',
    durationKey: 'codegen',
  },
  {
    index: 6,
    agentId: 'AGENT-06-VALIDATION',
    aliases: ['AGENT-06-VALIDATION'],
    label: 'Validation Oracle',
    durationKey: 'test',
  },
  {
    index: 7,
    agentId: 'AGENT-07-SECURITY-AUDIT',
    aliases: ['AGENT-07-SECURITY-AUDIT'],
    label: 'Security Audit',
    durationKey: 'evaluate',
  },
];

const MISSING_FIELD_TEXT = 'Not provided by engine';
const EVIDENCE_TRUNCATE_THRESHOLD = 96;

function pickAgentStepStatus(records: readonly PipelineTelemetryItem[]): string {
  if (records.length === 0) {
    return 'SKIPPED';
  }
  const danger = records.find((r) => resolveStatusTone(r.resultStatus) === 'danger');
  if (danger) {
    return danger.resultStatus;
  }
  const warning = records.find((r) => resolveStatusTone(r.resultStatus) === 'warning');
  if (warning) {
    return warning.resultStatus;
  }
  const last = records[records.length - 1];
  return last?.resultStatus || 'OBSERVED';
}

function getSvgBarFill(status: string): string {
  const tone = resolveStatusTone(status);
  switch (tone) {
    case 'success':
      return '#16A34A';
    case 'warning':
      return '#D97706';
    case 'danger':
      return '#DC2626';
    case 'info':
      return '#2563EB';
    default:
      return '#64748B';
  }
}

function isEvidenceLong(text: string): boolean {
  return text.length > EVIDENCE_TRUNCATE_THRESHOLD || text.includes('\n');
}

export function TelemetrySubPanel({
  selectedRunId,
  selectedRun,
  telemetryState,
  onRetry,
}: Readonly<TelemetrySubPanelProps>) {
  const searchInputId = useId();
  const [filterMode, setFilterMode] = useState<'all' | 'issues'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedRows, setExpandedRows] = useState<Readonly<Record<string, boolean>>>({});

  const items = useMemo(() => telemetryState.data ?? [], [telemetryState.data]);

  const issueItems = useMemo(
    () => items.filter((item) => ISSUE_STATUS_SET.has(item.resultStatus.trim().toUpperCase())),
    [items],
  );

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredItems = useMemo(() => {
    const base = filterMode === 'issues' ? issueItems : items;
    if (!normalizedQuery) {
      return base;
    }
    return base.filter((item) => {
      const haystack = [
        item.agentId,
        item.stage,
        item.decision,
        item.actionTaken,
        item.evidence,
        item.observation,
        item.resultStatus,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(normalizedQuery);
    });
  }, [filterMode, issueItems, items, normalizedQuery]);

  const timelineSteps = useMemo(() => {
    const durations = selectedRun?.durationsMs;
    const rawDurations = PIPELINE_AGENTS.map((agent) => {
      const ms = durations?.[agent.durationKey];
      return typeof ms === 'number' && Number.isFinite(ms) ? ms : null;
    });
    const maxDurationMs = rawDurations.reduce<number>(
      (max, val) => (val !== null && val > max ? val : max),
      0,
    );

    return PIPELINE_AGENTS.map((agent, idx) => {
      const agentRecords = items.filter((item) => agent.aliases.includes(item.agentId));
      const status = pickAgentStepStatus(agentRecords);
      const durationMs = rawDurations[idx] ?? null;
      const barWidthPct =
        durationMs !== null && maxDurationMs > 0
          ? Math.max(6, Math.round((durationMs / maxDurationMs) * 100))
          : 0;
      return {
        ...agent,
        records: agentRecords,
        status,
        durationMs,
        barWidthPct,
      };
    });
  }, [items, selectedRun]);

  const agentsRunCount = useMemo(
    () => timelineSteps.filter((step) => step.records.length > 0).length,
    [timelineSteps],
  );

  const durations = selectedRun?.durationsMs;
  const totalPipelineMs =
    durations && typeof durations.total === 'number' && Number.isFinite(durations.total)
      ? durations.total
      : null;
  const timedStagesCount = durations
    ? Object.entries(durations).filter(
        ([key, val]) => key !== 'total' && typeof val === 'number' && Number.isFinite(val),
      ).length
    : 0;

  const overallResult = useMemo(() => {
    if (selectedRun) {
      if (selectedRun.ok) {
        return {
          label: 'PASS',
          status: 'PASS',
          tone: 'success' as const,
          hint: 'Run summary verdict',
        };
      }
      if (selectedRun.hitlRequired) {
        return {
          label: 'HITL',
          status: 'NEEDS_HUMAN',
          tone: 'warning' as const,
          hint: `Paused at ${selectedRun.blockedAt ?? 'parse'}`,
        };
      }
      return {
        label: 'BLOCK',
        status: 'BLOCK',
        tone: 'danger' as const,
        hint: `Halted at ${selectedRun.blockedAt ?? 'unknown stage'}`,
      };
    }

    if (items.length === 0) {
      return {
        label: MISSING_FIELD_TEXT,
        status: undefined,
        tone: 'default' as const,
        hint: 'No run summary loaded',
      };
    }

    const hasDanger = items.some((i) => resolveStatusTone(i.resultStatus) === 'danger');
    if (hasDanger) {
      return {
        label: 'FAIL',
        status: 'FAIL',
        tone: 'danger' as const,
        hint: 'Derived from agent records',
      };
    }
    const hasWarning = items.some((i) => resolveStatusTone(i.resultStatus) === 'warning');
    if (hasWarning) {
      return {
        label: 'WARN',
        status: 'WARN',
        tone: 'warning' as const,
        hint: 'Derived from agent records',
      };
    }
    return {
      label: 'PASS',
      status: 'PASS',
      tone: 'success' as const,
      hint: 'Derived from agent records',
    };
  }, [selectedRun, items]);

  const rawJsonPayload = useMemo(
    () => ({
      runId: selectedRunId,
      durationsMs: selectedRun?.durationsMs ?? MISSING_FIELD_TEXT,
      telemetry: items,
    }),
    [selectedRunId, selectedRun, items],
  );

  if (!selectedRunId && telemetryState.status !== 'loading') {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="No pipeline run selected yet. Compile a policy in the Compiler tab or choose a saved run above to fetch its telemetry and diagnostics."
        />
      </div>
    );
  }

  if (telemetryState.status === 'loading') {
    return (
      <div className="logs-kit">
        <LoadingSkeleton
          label={`Loading telemetry and diagnostics for run ${selectedRunId ?? ''}…`}
          rows={4}
        />
      </div>
    );
  }

  if (telemetryState.status === 'unavailable') {
    return (
      <div className="logs-kit">
        <EmptyState
          title="Telemetry/Diagnostics Unavailable"
          description={telemetryState.message ?? 'No telemetry stored for this run.'}
        />
      </div>
    );
  }

  if (telemetryState.status === 'error') {
    return (
      <div className="logs-kit">
        <ErrorState
          title="Telemetry load failed:"
          message={telemetryState.message ?? 'Unexpected error loading telemetry.'}
          onRetry={selectedRunId ? onRetry : undefined}
        />
      </div>
    );
  }

  if (selectedRunId && telemetryState.status === 'ready' && items.length === 0) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No telemetry records stored"
          description={`No telemetry records were stored for run ${selectedRunId}.`}
        />
      </div>
    );
  }

  if (telemetryState.status !== 'ready') {
    return null;
  }

  return (
    <div className="logs-kit">
      <div className="logs-kpi-grid" role="region" aria-label="Telemetry summary metrics">
        <KpiTile
          label="Overall Result"
          value={overallResult.label}
          status={overallResult.status}
          hint={overallResult.hint}
          accent={overallResult.tone}
        />
        <KpiTile
          label="Total Pipeline Time"
          value={totalPipelineMs !== null ? `${totalPipelineMs} ms` : MISSING_FIELD_TEXT}
          hint={
            totalPipelineMs !== null
              ? `${timedStagesCount} timed stage${timedStagesCount === 1 ? '' : 's'}`
              : 'Stage timings unavailable'
          }
          accent="info"
        />
        <KpiTile
          label="Agents Run"
          value={`${agentsRunCount} / ${PIPELINE_AGENTS.length}`}
          hint={`${items.length} telemetry event${items.length === 1 ? '' : 's'}`}
          accent="default"
        />
        <KpiTile
          label="Issues / Flags"
          value={String(issueItems.length)}
          status={issueItems.length === 0 ? 'PASS' : 'FAIL'}
          statusTone={
            issueItems.length === 0
              ? 'success'
              : issueItems.some((i) => resolveStatusTone(i.resultStatus) === 'danger')
                ? 'danger'
                : 'warning'
          }
          hint={
            issueItems.length === 0
              ? 'No blocked or flagged agents'
              : `${issueItems.length} flagged record${issueItems.length === 1 ? '' : 's'}`
          }
          accent={issueItems.length === 0 ? 'success' : 'danger'}
        />
      </div>

      <SectionCard
        title="Pipeline Execution Timeline (Agent 0–7)"
        subtitle="Sequential O-A-D-A-V agent status and measured stage duration where reported."
      >
        <div
          className="logs-timeline-scroll"
          tabIndex={0}
          role="region"
          aria-label="Pipeline agent execution timeline"
        >
          <ol className="logs-timeline">
            {timelineSteps.map((step) => (
              <li key={step.agentId} className="logs-timeline-step">
                <div className="logs-timeline-top">
                  <span className="logs-timeline-index">Agent {step.index}</span>
                  <StatusBadge status={step.status} />
                </div>
                <div className="logs-timeline-name">{step.label}</div>
                <code className="logs-timeline-id">{step.agentId}</code>
                <div className="logs-timeline-duration">
                  <span className="logs-timeline-duration-text">
                    {step.durationMs !== null ? `${step.durationMs} ms` : MISSING_FIELD_TEXT}
                  </span>
                  {step.durationMs !== null ? (
                    <svg
                      className="logs-timeline-svg"
                      viewBox="0 0 100 6"
                      preserveAspectRatio="none"
                      aria-hidden="true"
                    >
                      <rect x="0" y="0" width="100" height="6" rx="3" fill="#E2E8F0" />
                      <rect
                        x="0"
                        y="0"
                        width={step.barWidthPct}
                        height="6"
                        rx="3"
                        fill={getSvgBarFill(step.status)}
                      />
                    </svg>
                  ) : null}
                </div>
              </li>
            ))}
          </ol>
        </div>
      </SectionCard>

      {issueItems.length > 0 ? (
        <SectionCard
          title={`Diagnostics Highlights (${issueItems.length})`}
          subtitle="Flagged agent warnings, test discrepancies, and pipeline halts."
        >
          <ul className="logs-highlights-list">
            {issueItems.map((diag, idx) => {
              const loc = parseLineColumnInfo(`${diag.observation} ${diag.evidence}`);
              return (
                <li
                  key={`${diag.agentId}-${diag.stage}-${idx}`}
                  className="logs-highlight-item"
                >
                  <StatusBadge status={diag.resultStatus} />
                  {loc.line !== null ? (
                    <StatusBadge
                      status="INFO"
                      label={`Line ${loc.line}${loc.col !== null ? `:${loc.col}` : ''}`}
                      tone="info"
                    />
                  ) : null}
                  <code>{diag.agentId}</code>
                  <span>({diag.stage}):</span>
                  <span>{diag.evidence || diag.observation || MISSING_FIELD_TEXT}</span>
                </li>
              );
            })}
          </ul>
        </SectionCard>
      ) : null}

      <SectionCard
        title="Agent Telemetry & Diagnostics"
        subtitle={`Showing ${filteredItems.length} of ${items.length} recorded telemetry entries.`}
        actions={
          <div className="logs-toolbar">
            <div className="logs-chip-group" role="group" aria-label="Filter telemetry records">
              <button
                type="button"
                className={`logs-chip${filterMode === 'all' ? ' logs-chip-active' : ''}`}
                aria-pressed={filterMode === 'all'}
                onClick={() => setFilterMode('all')}
              >
                All ({items.length})
              </button>
              <button
                type="button"
                className={`logs-chip${filterMode === 'issues' ? ' logs-chip-active' : ''}`}
                aria-pressed={filterMode === 'issues'}
                onClick={() => setFilterMode('issues')}
              >
                Issues only ({issueItems.length})
              </button>
            </div>
            <div className="logs-search-wrap">
              <label htmlFor={searchInputId} className="logs-sr-only">
                Search telemetry diagnostics
              </label>
              <input
                id={searchInputId}
                type="search"
                className="logs-search-input"
                value={searchQuery}
                placeholder="Search agent, phase, decision, evidence…"
                aria-label="Search telemetry diagnostics"
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>
          </div>
        }
      >
        {filteredItems.length === 0 ? (
          <EmptyState
            title="No matching telemetry records"
            description="No agent telemetry records match the active filter or search query."
            action={
              <button
                type="button"
                className="logs-btn logs-btn-secondary logs-btn-sm"
                onClick={() => {
                  setFilterMode('all');
                  setSearchQuery('');
                }}
              >
                Reset filters
              </button>
            }
          />
        ) : (
          <div
            className="logs-table-wrap"
            tabIndex={0}
            role="region"
            aria-label="Agent telemetry diagnostics table"
          >
            <table className="logs-table">
              <thead>
                <tr>
                  <th scope="col">Agent</th>
                  <th scope="col">Phase</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Action</th>
                  <th scope="col">Evidence</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {filteredItems.map((item, idx) => {
                  const rowKey = `${item.agentId}:${item.stage}:${item.actionTaken}:${item.timestamp ?? idx}`;
                  const evidenceText = item.evidence || item.observation || MISSING_FIELD_TEXT;
                  const longEvidence = isEvidenceLong(evidenceText);
                  const isExpanded = Boolean(expandedRows[rowKey]);

                  return (
                    <tr key={rowKey}>
                      <td>
                        <code>{item.agentId || MISSING_FIELD_TEXT}</code>
                      </td>
                      <td>{item.stage || MISSING_FIELD_TEXT}</td>
                      <td>{item.decision || MISSING_FIELD_TEXT}</td>
                      <td>
                        <code>{item.actionTaken || MISSING_FIELD_TEXT}</code>
                      </td>
                      <td>
                        <p
                          className={`logs-evidence-text${longEvidence && !isExpanded ? ' logs-evidence-clamped' : ''}`}
                        >
                          {evidenceText}
                        </p>
                        {longEvidence ? (
                          <button
                            type="button"
                            className="logs-inline-toggle"
                            aria-expanded={isExpanded}
                            onClick={() =>
                              setExpandedRows((prev) => ({ ...prev, [rowKey]: !prev[rowKey] }))
                            }
                          >
                            {isExpanded ? 'Show less' : 'Show more'}
                          </button>
                        ) : null}
                      </td>
                      <td>
                        <StatusBadge status={item.resultStatus || 'UNKNOWN'} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <RawJsonDrawer data={rawJsonPayload} title="View raw JSON" />
    </div>
  );
}
