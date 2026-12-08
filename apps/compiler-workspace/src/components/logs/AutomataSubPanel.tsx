'use client';

import { type KeyboardEvent, type PointerEvent, type WheelEvent, useId, useMemo, useRef, useState } from 'react';
import type { AutomataReference, AutomataStagePayload } from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import {
  buildTransitionTableRows,
  DFA_NODE_RADIUS,
  layoutDfaDiagram,
  MAX_VISIBLE_DFA_STATES,
  summarizeDfaMetrics,
} from './dfa-layout';
import {
  EmptyState,
  ErrorState,
  KpiTile,
  LoadingSkeleton,
  RawJsonDrawer,
  SectionCard,
} from './ui';

export interface AutomataSubPanelProps {
  readonly selectedRunId: string | null;
  readonly automataRef?: AutomataReference | null | undefined;
  readonly state: StageSlotState<AutomataStagePayload>;
  readonly onRetry: () => void;
}

const TRANSITION_PAGE_SIZE = 25;

function getStateColors(opts: {
  readonly isHighlighted: boolean;
  readonly isStart: boolean;
  readonly isAccepting: boolean;
  readonly isRejectState: boolean;
}): { readonly fill: string; readonly stroke: string; readonly text: string } {
  if (opts.isHighlighted) {
    return { fill: '#EFF6FF', stroke: '#2563EB', text: '#1E3A8A' };
  }
  if (opts.isRejectState) {
    return { fill: '#FEF2F2', stroke: '#DC2626', text: '#991B1B' };
  }
  if (opts.isAccepting) {
    return { fill: '#F0FDF4', stroke: '#16A34A', text: '#166534' };
  }
  if (opts.isStart) {
    return { fill: '#EFF6FF', stroke: '#2563EB', text: '#1E3A8A' };
  }
  return { fill: '#FFFFFF', stroke: '#64748B', text: '#0F172A' };
}

export function AutomataSubPanel({
  selectedRunId,
  automataRef,
  state,
  onRetry,
}: Readonly<AutomataSubPanelProps>) {
  const focusSelectId = useId();
  const tablePanelId = useId();
  const searchInputId = useId();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragOriginRef = useRef<{
    readonly x: number;
    readonly y: number;
    readonly panX: number;
    readonly panY: number;
  } | null>(null);

  const [focusStateId, setFocusStateId] = useState<number | undefined>(undefined);
  const [highlightedStateId, setHighlightedStateId] = useState<number | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<{ readonly x: number; readonly y: number }>({ x: 0, y: 0 });
  const [exportMessage, setExportMessage] = useState<string | null>(null);

  const [tableOpen, setTableOpen] = useState(false);
  const [tableSearch, setTableSearch] = useState('');
  const [tablePage, setTablePage] = useState(0);

  const payload = state.data;
  const dfa = payload?.dfa ?? null;

  const metrics = useMemo(() => {
    if (!payload) return null;
    const mergedPayload: AutomataStagePayload = {
      ...payload,
      ...(payload.metrics
        ? {}
        : automataRef?.metrics
          ? { metrics: automataRef.metrics }
          : {}),
    };
    return summarizeDfaMetrics(mergedPayload);
  }, [payload, automataRef]);

  const layout = useMemo(() => {
    if (!dfa) return null;
    return layoutDfaDiagram(dfa, focusStateId, MAX_VISIBLE_DFA_STATES);
  }, [dfa, focusStateId]);

  const allTransitionRows = useMemo(
    () => (dfa?.states ? buildTransitionTableRows(dfa.states) : []),
    [dfa],
  );

  const normalizedSearch = tableSearch.trim().toLowerCase();
  const filteredRows = useMemo(() => {
    if (!normalizedSearch) return allTransitionRows;
    return allTransitionRows.filter((row) =>
      `q${row.stateId} ${row.symbolClass} q${row.nextStateId}`
        .toLowerCase()
        .includes(normalizedSearch),
    );
  }, [allTransitionRows, normalizedSearch]);

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / TRANSITION_PAGE_SIZE));
  const clampedPage = Math.min(tablePage, totalPages - 1);
  const pagedRows = filteredRows.slice(
    clampedPage * TRANSITION_PAGE_SIZE,
    (clampedPage + 1) * TRANSITION_PAGE_SIZE,
  );

  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="No pipeline run selected yet. Compile a policy in the Compiler tab or choose a saved run above to load Automata DFA."
        />
      </div>
    );
  }

  if (state.status === 'idle' || state.status === 'loading') {
    return (
      <div className="logs-kit">
        <LoadingSkeleton label={`Loading Automata DFA for run ${selectedRunId}…`} rows={4} />
      </div>
    );
  }

  if (state.status === 'unavailable') {
    return (
      <div className="logs-kit">
        <EmptyState
          title="Automata Unavailable"
          description={state.message ?? 'Not provided by engine.'}
        />
      </div>
    );
  }

  if (state.status === 'error') {
    return (
      <div className="logs-kit">
        <ErrorState
          title="Unable to load Automata DFA:"
          message={state.message ?? 'Unexpected server error.'}
          onRetry={onRetry}
        />
      </div>
    );
  }

  if (!payload || !dfa || !metrics || !layout) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="Automata Unavailable"
          description="Not provided by engine"
        />
      </div>
    );
  }

  const adjustZoom = (delta: number): void => {
    setZoom((prev) => Math.min(2.2, Math.max(0.45, Number((prev + delta).toFixed(2)))));
  };

  const fitView = (): void => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handleWheel = (e: WheelEvent<HTMLDivElement>): void => {
    e.preventDefault();
    adjustZoom(e.deltaY < 0 ? 0.1 : -0.1);
  };

  const handlePointerDown = (e: PointerEvent<HTMLDivElement>): void => {
    if ((e.target as HTMLElement).closest('button, [data-interactive="true"]')) {
      return;
    }
    dragOriginRef.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
  };

  const handlePointerMove = (e: PointerEvent<HTMLDivElement>): void => {
    const origin = dragOriginRef.current;
    if (!origin) return;
    setPan({
      x: origin.panX + (e.clientX - origin.x),
      y: origin.panY + (e.clientY - origin.y),
    });
  };

  const handlePointerEnd = (): void => {
    dragOriginRef.current = null;
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>): void => {
    if (e.key === '+' || e.key === '=') {
      e.preventDefault();
      adjustZoom(0.15);
    } else if (e.key === '-') {
      e.preventDefault();
      adjustZoom(-0.15);
    } else if (e.key === '0') {
      e.preventDefault();
      fitView();
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setPan((p) => ({ x: p.x + 24, y: p.y }));
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      setPan((p) => ({ x: p.x - 24, y: p.y }));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setPan((p) => ({ x: p.x, y: p.y + 24 }));
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setPan((p) => ({ x: p.x, y: p.y - 24 }));
    }
  };

  const handleExportSvg = (): void => {
    const svgEl = svgRef.current;
    if (!svgEl || typeof XMLSerializer === 'undefined') {
      setExportMessage('SVG export is unavailable in this environment.');
      return;
    }
    const clone = svgEl.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', String(layout.width));
    clone.setAttribute('height', String(layout.height));
    const markup = new XMLSerializer().serializeToString(clone);
    const blob = new Blob([markup], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `policy-dfa-${selectedRunId.slice(0, 8)}.svg`;
    link.click();
    URL.revokeObjectURL(url);
    setExportMessage('Exported SVG.');
  };

  const allStatesList = dfa.states ?? [];

  return (
    <div className="logs-kit">
      <div
        className={`logs-dfa-kpi-grid${metrics.nfaStateCount !== null ? ' logs-dfa-kpi-5' : ''}`}
        role="region"
        aria-label="DFA metrics summary"
      >
        <KpiTile
          label="DFA States"
          value={metrics.dfaStates.toLocaleString()}
          hint={`Start state: q${dfa.startState}`}
          accent="info"
        />
        <KpiTile
          label="Transitions"
          value={metrics.explicitTransitionsCount.toLocaleString()}
          hint="Explicit state transitions"
          accent="default"
        />
        <KpiTile
          label="Alphabet Size"
          value={metrics.alphabetSize.toLocaleString()}
          hint="Distinct explicit symbols"
          accent="default"
        />
        <KpiTile
          label="Accepting States"
          value={metrics.acceptingStatesCount.toLocaleString()}
          hint={`${metrics.rejectStatesCount} reject/trap`}
          accent="success"
        />
        {metrics.nfaStateCount !== null ? (
          <KpiTile
            label="NFA States"
            value={metrics.nfaStateCount.toLocaleString()}
            hint={
              typeof dfa.rawDfaStateCount === 'number'
                ? `Raw DFA: ${dfa.rawDfaStateCount}`
                : 'Pre-subset construction'
            }
            accent="default"
          />
        ) : null}
      </div>

      <SectionCard
        title="DFA State Diagram"
        subtitle={
          layout.isFocusMode
            ? `Showing ${layout.visibleStateCount} of ${layout.totalStates} states (focus depth 2 from q${layout.focusStateId})`
            : `Showing ${layout.visibleStateCount} of ${layout.totalStates} states`
        }
        actions={
          <div className="logs-ast-actions">
            {layout.isFocusMode && allStatesList.length > 0 ? (
              <div className="logs-dfa-focus-picker">
                <label htmlFor={focusSelectId} className="logs-dfa-focus-label">
                  Focus state
                </label>
                <select
                  id={focusSelectId}
                  className="logs-select"
                  value={layout.focusStateId}
                  onChange={(e) => setFocusStateId(Number.parseInt(e.target.value, 10))}
                >
                  {allStatesList.map((st) => (
                    <option key={st.id} value={st.id}>
                      q{st.id}
                      {st.id === dfa.startState
                        ? ' (start)'
                        : st.isRejectState
                          ? ' (reject)'
                          : ''}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
            <button
              type="button"
              className="logs-btn logs-btn-secondary logs-btn-sm"
              onClick={handleExportSvg}
            >
              Export SVG
            </button>
          </div>
        }
      >
        {layout.isFocusMode ? (
          <div className="logs-dfa-focus-banner" role="status">
            Showing {layout.visibleStateCount} of {layout.totalStates} states centered on{' '}
            <code>q{layout.focusStateId}</code> (up to depth 2).
          </div>
        ) : null}

        {exportMessage ? <div className="logs-ast-status-line">{exportMessage}</div> : null}

        {layout.nodes.length === 0 ? (
          <EmptyState
            title="No DFA states"
            description="Not provided by engine"
          />
        ) : (
          <>
            <div className="logs-ast-zoom-bar" role="group" aria-label="DFA diagram zoom controls">
              <button
                type="button"
                className="logs-btn logs-btn-secondary logs-btn-sm"
                aria-label="Zoom in DFA diagram"
                onClick={() => adjustZoom(0.15)}
              >
                +
              </button>
              <button
                type="button"
                className="logs-btn logs-btn-secondary logs-btn-sm"
                aria-label="Zoom out DFA diagram"
                onClick={() => adjustZoom(-0.15)}
              >
                -
              </button>
              <button
                type="button"
                className="logs-btn logs-btn-secondary logs-btn-sm"
                aria-label="Fit DFA diagram to view"
                onClick={fitView}
              >
                Fit ({Math.round(zoom * 100)}%)
              </button>
            </div>

            <div
              className="logs-ast-canvas"
              tabIndex={0}
              role="region"
              aria-label="Interactive DFA state diagram; drag to pan, scroll or press plus and minus to zoom"
              onWheel={handleWheel}
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerEnd}
              onPointerCancel={handlePointerEnd}
              onKeyDown={handleKeyDown}
            >
              <svg
                ref={svgRef}
                className="logs-ast-svg"
                viewBox={`0 0 ${layout.width} ${layout.height}`}
                width={layout.width}
                height={layout.height}
                role="img"
                aria-label={`Minimized DFA diagram showing ${layout.visibleStateCount} of ${layout.totalStates} states`}
                style={{
                  transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                  transformOrigin: 'top left',
                }}
              >
                <defs>
                  <marker
                    id="dfa-arrow"
                    viewBox="0 0 10 10"
                    refX="8"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B" />
                  </marker>
                  <marker
                    id="dfa-arrow-active"
                    viewBox="0 0 10 10"
                    refX="8"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#2563EB" />
                  </marker>
                </defs>

                <rect x="0" y="0" width={layout.width} height={layout.height} fill="#FFFFFF" />

                <g>
                  {layout.edges.map((edge) => {
                    const isEdgeActive =
                      highlightedStateId !== null &&
                      (edge.from === highlightedStateId || edge.to === highlightedStateId);
                    return (
                      <g key={edge.id}>
                        <path
                          d={edge.pathD}
                          fill="none"
                          stroke={isEdgeActive ? '#2563EB' : '#94A3B8'}
                          strokeWidth={isEdgeActive ? 2 : 1.35}
                          markerEnd={isEdgeActive ? 'url(#dfa-arrow-active)' : 'url(#dfa-arrow)'}
                        />
                        <rect
                          x={edge.labelX - Math.min(64, Math.max(18, edge.symbolClass.length * 3.6))}
                          y={edge.labelY - 10}
                          width={Math.min(128, Math.max(36, edge.symbolClass.length * 7.2))}
                          height="15"
                          rx="4"
                          fill="#FFFFFF"
                          fillOpacity="0.92"
                        />
                        <text
                          x={edge.labelX}
                          y={edge.labelY + 1}
                          textAnchor="middle"
                          fontSize="10"
                          fontWeight="600"
                          fontFamily="ui-monospace, Consolas, monospace"
                          fill={isEdgeActive ? '#1D4ED8' : '#475569'}
                        >
                          {edge.symbolClass}
                        </text>
                      </g>
                    );
                  })}
                </g>

                <g>
                  {layout.nodes.map((node) => {
                    const isHighlighted = highlightedStateId === node.id;
                    const colors = getStateColors({
                      isHighlighted,
                      isStart: node.isStart,
                      isAccepting: node.isAccepting,
                      isRejectState: node.isRejectState,
                    });

                    return (
                      <g
                        key={node.id}
                        tabIndex={0}
                        data-interactive="true"
                        aria-label={`State q${node.id}${node.isStart ? ', start' : ''}${
                          node.isAccepting ? ', accepting' : ''
                        }${node.isRejectState ? ', reject trap' : ''}`}
                        style={{ cursor: 'pointer' }}
                        onMouseEnter={() => setHighlightedStateId(node.id)}
                        onMouseLeave={() => setHighlightedStateId(null)}
                        onFocus={() => setHighlightedStateId(node.id)}
                        onBlur={() => setHighlightedStateId(null)}
                        onClick={() => setHighlightedStateId(node.id)}
                      >
                        {node.isStart ? (
                          <path
                            d={`M ${node.x - DFA_NODE_RADIUS - 28} ${node.y} L ${node.x - DFA_NODE_RADIUS - 3} ${node.y}`}
                            fill="none"
                            stroke="#2563EB"
                            strokeWidth="2"
                            markerEnd="url(#dfa-arrow-active)"
                          />
                        ) : null}
                        <circle
                          cx={node.x}
                          cy={node.y}
                          r={DFA_NODE_RADIUS}
                          fill={colors.fill}
                          stroke={colors.stroke}
                          strokeWidth={isHighlighted ? 2.5 : 1.75}
                        />
                        {node.isAccepting ? (
                          <circle
                            cx={node.x}
                            cy={node.y}
                            r={DFA_NODE_RADIUS - 5}
                            fill="none"
                            stroke={colors.stroke}
                            strokeWidth="1.25"
                          />
                        ) : null}
                        <text
                          x={node.x}
                          y={node.y + 4}
                          textAnchor="middle"
                          fontSize="12"
                          fontWeight="700"
                          fontFamily="ui-monospace, Consolas, monospace"
                          fill={colors.text}
                        >
                          {`q${node.id}`}
                        </text>
                      </g>
                    );
                  })}
                </g>
              </svg>
            </div>
          </>
        )}
      </SectionCard>

      <section className="logs-drawer" aria-label="DFA transition table">
        <div className="logs-drawer-header">
          <button
            type="button"
            className="logs-drawer-toggle"
            aria-expanded={tableOpen}
            aria-controls={tablePanelId}
            onClick={() => setTableOpen((prev) => !prev)}
          >
            <span className="logs-drawer-chevron" aria-hidden="true">
              {tableOpen ? '▾' : '▸'}
            </span>
            <span>Transition table ({filteredRows.length})</span>
          </button>
        </div>
        <div id={tablePanelId} className="logs-drawer-body" hidden={!tableOpen}>
          <div className="logs-card-body">
            <div className="logs-toolbar">
              <div className="logs-search-wrap">
                <label htmlFor={searchInputId} className="logs-sr-only">
                  Search transitions
                </label>
                <input
                  id={searchInputId}
                  type="search"
                  className="logs-search-input"
                  aria-label="Search transitions"
                  placeholder="Search state (q0), symbol class, or next…"
                  value={tableSearch}
                  onChange={(e) => {
                    setTableSearch(e.target.value);
                    setTablePage(0);
                  }}
                />
              </div>
              <div className="logs-ast-actions">
                <span className="logs-ast-status-line">
                  Page {clampedPage + 1} of {totalPages}
                </span>
                <button
                  type="button"
                  className="logs-btn logs-btn-secondary logs-btn-sm"
                  disabled={clampedPage === 0}
                  onClick={() => setTablePage((p) => Math.max(0, p - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="logs-btn logs-btn-secondary logs-btn-sm"
                  disabled={clampedPage >= totalPages - 1}
                  onClick={() => setTablePage((p) => Math.min(totalPages - 1, p + 1))}
                >
                  Next
                </button>
              </div>
            </div>

            {pagedRows.length === 0 ? (
              <EmptyState
                title="No matching transitions"
                description="No DFA transitions match the current search filter."
              />
            ) : (
              <div
                className="logs-table-wrap"
                tabIndex={0}
                role="region"
                aria-label="DFA transitions list"
              >
                <table className="logs-table">
                  <thead>
                    <tr>
                      <th scope="col">State</th>
                      <th scope="col">Symbol class</th>
                      <th scope="col">Next</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pagedRows.map((row) => (
                      <tr key={row.id}>
                        <td>
                          <code>q{row.stateId}</code>
                        </td>
                        <td>
                          <code>{row.symbolClass}</code>
                        </td>
                        <td>
                          <code>q{row.nextStateId}</code>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </section>

      <RawJsonDrawer data={payload} title="View raw JSON" />
    </div>
  );
}
