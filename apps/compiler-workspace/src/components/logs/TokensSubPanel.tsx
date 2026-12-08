'use client';

import { Fragment, useId, useMemo, useState } from 'react';
import type { TokenItem, TokensStagePayload } from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import {
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  RawJsonDrawer,
  SectionCard,
  StatusBadge,
} from './ui';

export interface TokensSubPanelProps {
  readonly selectedRunId: string | null;
  readonly state: StageSlotState<TokensStagePayload>;
  readonly onRetry: () => void;
}

const STREAM_PREVIEW_LIMIT = 200;

const KNOWN_TYPE_ORDER = [
  'Identifier',
  'Number',
  'String',
  'Boolean',
  'Newline',
  'End',
  'Unknown',
] as const;

function getTokenTypeClass(type: string): string {
  switch (type.trim().toLowerCase()) {
    case 'identifier':
      return 'logs-token-type-identifier';
    case 'number':
      return 'logs-token-type-number';
    case 'string':
      return 'logs-token-type-string';
    case 'boolean':
      return 'logs-token-type-boolean';
    case 'newline':
      return 'logs-token-type-newline';
    case 'end':
      return 'logs-token-type-end';
    default:
      return 'logs-token-type-unknown';
  }
}

function formatTokenChipText(tok: TokenItem): string {
  if (tok.type === 'Newline') {
    return '↵ \\n';
  }
  if (tok.type === 'End' && (!tok.lexeme || tok.lexeme === '')) {
    return 'EOF';
  }
  return tok.lexeme;
}

function formatLineCol(tok: TokenItem): string | null {
  if (typeof tok.line === 'number' && typeof tok.col === 'number') {
    return `${tok.line}:${tok.col}`;
  }
  if (typeof tok.line === 'number') {
    return `Line ${tok.line}`;
  }
  return null;
}

export function TokensSubPanel({
  selectedRunId,
  state,
  onRetry,
}: Readonly<TokensSubPanelProps>) {
  const detailsPanelId = useId();
  const typeSelectId = useId();
  const searchInputId = useId();

  const [hideNewlines, setHideNewlines] = useState(false);
  const [showAllStream, setShowAllStream] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  const payload = state.data;
  const items = useMemo(() => payload?.items ?? [], [payload]);

  const typeCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const tok of items) {
      const t = tok.type || 'Unknown';
      counts.set(t, (counts.get(t) ?? 0) + 1);
    }
    const ordered: Array<{ readonly type: string; readonly count: number }> = [];
    for (const known of KNOWN_TYPE_ORDER) {
      const count = counts.get(known);
      if (count !== undefined) {
        ordered.push({ type: known, count });
        counts.delete(known);
      }
    }
    for (const [type, count] of counts.entries()) {
      ordered.push({ type, count });
    }
    return ordered;
  }, [items]);

  const visibleStreamItems = useMemo(
    () => (hideNewlines ? items.filter((tok) => tok.type !== 'Newline') : items),
    [hideNewlines, items],
  );

  const hasMoreThanLimit = visibleStreamItems.length > STREAM_PREVIEW_LIMIT;
  const displayedStreamItems =
    hasMoreThanLimit && !showAllStream
      ? visibleStreamItems.slice(0, STREAM_PREVIEW_LIMIT)
      : visibleStreamItems;

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const indexedRows = useMemo(
    () =>
      items
        .map((tok, idx) => ({ tok, rowNumber: idx + 1 }))
        .filter(({ tok }) => {
          if (hideNewlines && tok.type === 'Newline') {
            return false;
          }
          if (typeFilter !== 'ALL' && tok.type !== typeFilter) {
            return false;
          }
          if (!normalizedQuery) {
            return true;
          }
          const loc = formatLineCol(tok) ?? '';
          return `${tok.type} ${tok.lexeme} ${loc}`.toLowerCase().includes(normalizedQuery);
        }),
    [hideNewlines, items, normalizedQuery, typeFilter],
  );

  const hasPositions = useMemo(
    () => items.some((tok) => typeof tok.line === 'number' || typeof tok.col === 'number'),
    [items],
  );

  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="No pipeline run selected yet. Compile a policy in the Compiler tab or choose a saved run above to load Tokens."
        />
      </div>
    );
  }

  if (state.status === 'idle' || state.status === 'loading') {
    return (
      <div className="logs-kit">
        <LoadingSkeleton label={`Loading Tokens for run ${selectedRunId}…`} rows={3} />
      </div>
    );
  }

  if (state.status === 'unavailable') {
    return (
      <div className="logs-kit">
        <EmptyState
          title="Tokens Unavailable"
          description={
            state.message ??
            `Tokens is unavailable for run ${selectedRunId} (compilation may have halted at an earlier stage).`
          }
        />
      </div>
    );
  }

  if (state.status === 'error') {
    return (
      <div className="logs-kit">
        <ErrorState
          title="Unable to load Tokens:"
          message={state.message ?? 'Unexpected server error.'}
          onRetry={onRetry}
        />
      </div>
    );
  }

  if (!payload) {
    return null;
  }

  const decisionLabel = payload.decision ?? (payload.ok ? 'PROCEED' : 'BLOCK');

  return (
    <div className="logs-kit">
      <div className="logs-token-summary" role="region" aria-label="Token summary">
        <div className="logs-token-summary-left">
          <span className="logs-token-total">
            Total tokens: <code>{payload.count}</code>
          </span>
          <StatusBadge status={decisionLabel} />
          <div className="logs-token-counts">
            {typeCounts.map((entry) => (
              <span
                key={entry.type}
                className={`logs-token-pill ${getTokenTypeClass(entry.type)}`}
              >
                {entry.type}: {entry.count}
              </span>
            ))}
          </div>
        </div>
        <label className="logs-token-checkbox">
          <input
            type="checkbox"
            checked={hideNewlines}
            onChange={(e) => setHideNewlines(e.target.checked)}
          />
          <span>Hide Newline tokens</span>
        </label>
      </div>

      {visibleStreamItems.length === 0 ? (
        <EmptyState
          title="No tokens recorded"
          description="No tokens recorded for this stage under the current filter."
        />
      ) : (
        <>
          <SectionCard
            title="Token Stream"
            subtitle={
              hasMoreThanLimit && !showAllStream
                ? `Showing first ${STREAM_PREVIEW_LIMIT} of ${visibleStreamItems.length} tokens in lexical order.`
                : `Showing ${displayedStreamItems.length} tokens in lexical order.`
            }
            actions={
              hasMoreThanLimit ? (
                <button
                  type="button"
                  className="logs-btn logs-btn-secondary logs-btn-sm"
                  onClick={() => setShowAllStream((prev) => !prev)}
                >
                  {showAllStream
                    ? `Show first ${STREAM_PREVIEW_LIMIT}`
                    : `Show all (${visibleStreamItems.length})`}
                </button>
              ) : undefined
            }
          >
            <div className="logs-token-stream" role="list" aria-label="Ordered token stream">
              {displayedStreamItems.map((tok, idx) => {
                const loc = formatLineCol(tok);
                const tooltip = loc ? `${tok.type} · Line ${loc}` : tok.type;
                const display = formatTokenChipText(tok);
                return (
                  <Fragment key={`${tok.type}-${tok.line}-${tok.col}-${idx}`}>
                    <span
                      role="listitem"
                      tabIndex={0}
                      className={`logs-token-chip ${getTokenTypeClass(tok.type)}`}
                      title={tooltip}
                      data-tooltip={tooltip}
                      aria-label={`${tok.type} ${display}${loc ? `, line ${loc}` : ''}`}
                    >
                      {display}
                    </span>
                    {tok.type === 'Newline' ? (
                      <span className="logs-token-break" aria-hidden="true" />
                    ) : null}
                  </Fragment>
                );
              })}
            </div>
          </SectionCard>

          <div className="logs-token-legend" role="region" aria-label="Token type legend">
            <span className="logs-token-legend-label">Legend</span>
            {typeCounts.map((entry) => (
              <span
                key={`legend-${entry.type}`}
                className={`logs-token-pill ${getTokenTypeClass(entry.type)}`}
              >
                {entry.type}
              </span>
            ))}
          </div>

          <section className="logs-drawer" aria-label="Token details table">
            <div className="logs-drawer-header">
              <button
                type="button"
                className="logs-drawer-toggle"
                aria-expanded={detailsOpen}
                aria-controls={detailsPanelId}
                onClick={() => setDetailsOpen((prev) => !prev)}
              >
                <span className="logs-drawer-chevron" aria-hidden="true">
                  {detailsOpen ? '▾' : '▸'}
                </span>
                <span>Details ({indexedRows.length})</span>
              </button>
            </div>
            <div id={detailsPanelId} className="logs-drawer-body" hidden={!detailsOpen}>
              <div className="logs-card-body">
                <div className="logs-toolbar">
                  <div>
                    <label htmlFor={typeSelectId} className="logs-sr-only">
                      Filter by token type
                    </label>
                    <select
                      id={typeSelectId}
                      className="logs-select"
                      aria-label="Filter by token type"
                      value={typeFilter}
                      onChange={(e) => setTypeFilter(e.target.value)}
                    >
                      <option value="ALL">All types ({items.length})</option>
                      {typeCounts.map((entry) => (
                        <option key={`opt-${entry.type}`} value={entry.type}>
                          {entry.type} ({entry.count})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="logs-search-wrap">
                    <label htmlFor={searchInputId} className="logs-sr-only">
                      Search tokens
                    </label>
                    <input
                      id={searchInputId}
                      type="search"
                      className="logs-search-input"
                      aria-label="Search tokens"
                      placeholder="Search value, type, or line:col…"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                    />
                  </div>
                </div>

                {indexedRows.length === 0 ? (
                  <EmptyState
                    title="No matching tokens"
                    description="No tokens match the selected type filter or search query."
                  />
                ) : (
                  <div
                    className="logs-table-wrap"
                    tabIndex={0}
                    role="region"
                    aria-label="Token details list"
                  >
                    <table className="logs-table">
                      <thead>
                        <tr>
                          <th scope="col">#</th>
                          <th scope="col">Type</th>
                          <th scope="col">Value</th>
                          {hasPositions ? <th scope="col">Line:Col</th> : null}
                        </tr>
                      </thead>
                      <tbody>
                        {indexedRows.map(({ tok, rowNumber }) => {
                          const loc = formatLineCol(tok);
                          return (
                            <tr key={`row-${rowNumber}`}>
                              <td>{rowNumber}</td>
                              <td>
                                <span
                                  className={`logs-token-pill ${getTokenTypeClass(tok.type)}`}
                                >
                                  {tok.type}
                                </span>
                              </td>
                              <td>
                                <code>{formatTokenChipText(tok)}</code>
                              </td>
                              {hasPositions ? <td>{loc ?? '—'}</td> : null}
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          </section>
        </>
      )}

      <RawJsonDrawer data={payload} title="View raw JSON" />
    </div>
  );
}
