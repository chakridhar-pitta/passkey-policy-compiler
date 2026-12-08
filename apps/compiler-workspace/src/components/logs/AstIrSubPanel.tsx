'use client';

import { type KeyboardEvent, type PointerEvent, type WheelEvent, useId, useMemo, useRef, useState } from 'react';
import type { AstStagePayload, IrStagePayload } from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import {
  type AstNodeCategory,
  type AstTreeNode,
  buildAstTree,
  buildIrGroups,
  doesAstNodeMatchQuery,
  findTreeNodeById,
  getDefaultCollapsedIds,
  layoutTidyTree,
  MAX_RENDERED_AST_NODES,
} from './ast-tree-layout';
import {
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  RawJsonDrawer,
  SectionCard,
  StatusBadge,
} from './ui';

export interface AstIrSubPanelProps {
  readonly selectedRunId: string | null;
  readonly astState: StageSlotState<AstStagePayload>;
  readonly irState: StageSlotState<IrStagePayload>;
  readonly onRetryAst: () => void;
  readonly onRetryIr: () => void;
  readonly onOpenAutomata: () => void;
}

interface CategoryStyle {
  readonly fill: string;
  readonly stroke: string;
  readonly text: string;
  readonly dot: string;
  readonly legendLabel: string;
  readonly glyph: string;
}

const CATEGORY_STYLE_MAP: Readonly<Record<AstNodeCategory, CategoryStyle>> = {
  'policy-root': {
    fill: '#EFF6FF',
    stroke: '#93C5FD',
    text: '#1E3A8A',
    dot: '#2563EB',
    legendLabel: 'Policy root',
    glyph: 'P',
  },
  length: {
    fill: '#F0FDF4',
    stroke: '#86EFAC',
    text: '#14532D',
    dot: '#16A34A',
    legendLabel: 'Length',
    glyph: 'L',
  },
  require: {
    fill: '#EEF2FF',
    stroke: '#A5B4FC',
    text: '#312E81',
    dot: '#2563EB',
    legendLabel: 'Require',
    glyph: 'R',
  },
  forbid: {
    fill: '#FFFBEB',
    stroke: '#FCD34D',
    text: '#78350F',
    dot: '#D97706',
    legendLabel: 'Forbid',
    glyph: 'F',
  },
  blacklist: {
    fill: '#FEF2F2',
    stroke: '#FCA5A5',
    text: '#7F1D1D',
    dot: '#DC2626',
    legendLabel: 'Blacklist',
    glyph: 'B',
  },
  strength: {
    fill: '#F0F9FF',
    stroke: '#7DD3FC',
    text: '#0C4A6E',
    dot: '#0284C7',
    legendLabel: 'Strength',
    glyph: 'S',
  },
  attribute: {
    fill: '#F8FAFC',
    stroke: '#CBD5E1',
    text: '#334155',
    dot: '#64748B',
    legendLabel: 'Attribute',
    glyph: 'A',
  },
};

const LEGEND_CATEGORIES: readonly AstNodeCategory[] = [
  'policy-root',
  'length',
  'require',
  'forbid',
  'blacklist',
  'strength',
];

function truncateText(text: string, maxChars: number): string {
  if (text.length <= maxChars) {
    return text;
  }
  return `${text.slice(0, Math.max(1, maxChars - 1))}…`;
}

function AstOutlineTreeItem({
  node,
  collapsedIds,
  selectedNodeId,
  normalizedQuery,
  onToggleCollapse,
  onSelectNode,
}: Readonly<{
  node: AstTreeNode;
  collapsedIds: ReadonlySet<string>;
  selectedNodeId: string;
  normalizedQuery: string;
  onToggleCollapse: (id: string) => void;
  onSelectNode: (id: string) => void;
}>) {
  const hasChildren = node.children.length > 0;
  const isCollapsed = collapsedIds.has(node.id);
  const isSelected = selectedNodeId === node.id;
  const isMatch = doesAstNodeMatchQuery(node, normalizedQuery);
  const style = CATEGORY_STYLE_MAP[node.category];

  return (
    <li
      role="treeitem"
      aria-expanded={hasChildren ? !isCollapsed : undefined}
      aria-selected={isSelected}
      className="logs-outline-item"
    >
      <div
        className={`logs-outline-row${isSelected ? ' logs-outline-row-selected' : ''}${
          isMatch ? ' logs-outline-row-match' : ''
        }`}
      >
        {hasChildren ? (
          <button
            type="button"
            className="logs-outline-expander"
            aria-label={`${isCollapsed ? 'Expand' : 'Collapse'} ${node.title}`}
            onClick={() => onToggleCollapse(node.id)}
          >
            {isCollapsed ? '▸' : '▾'}
          </button>
        ) : (
          <span className="logs-outline-spacer" aria-hidden="true" />
        )}
        <button
          type="button"
          className="logs-outline-select"
          onClick={() => onSelectNode(node.id)}
        >
          <span
            className="logs-outline-type"
            style={{ backgroundColor: style.fill, borderColor: style.stroke, color: style.text }}
          >
            {node.typeLabel}
          </span>
          <span className="logs-outline-title">{node.title}</span>
          {node.line !== null ? (
            <span className="logs-outline-pos">
              Line {node.line}
              {node.col !== null ? `:${node.col}` : ''}
            </span>
          ) : null}
        </button>
      </div>
      {hasChildren && !isCollapsed ? (
        <ul role="group" className="logs-outline-group">
          {node.children.map((child) => (
            <AstOutlineTreeItem
              key={child.id}
              node={child}
              collapsedIds={collapsedIds}
              selectedNodeId={selectedNodeId}
              normalizedQuery={normalizedQuery}
              onToggleCollapse={onToggleCollapse}
              onSelectNode={onSelectNode}
            />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function SyntaxTreePanel({
  selectedRunId,
  astState,
  onRetry,
}: Readonly<{
  selectedRunId: string;
  astState: StageSlotState<AstStagePayload>;
  onRetry: () => void;
}>) {
  const searchInputId = useId();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragOriginRef = useRef<{ readonly x: number; readonly y: number; readonly panX: number; readonly panY: number } | null>(null);

  const [viewMode, setViewMode] = useState<'graph' | 'outline'>('graph');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('ast-root');
  const [userCollapsedIds, setUserCollapsedIds] = useState<ReadonlySet<string> | null>(null);
  const [nodeRenderBudget, setNodeRenderBudget] = useState(MAX_RENDERED_AST_NODES);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<{ readonly x: number; readonly y: number }>({ x: 0, y: 0 });
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [exportMessage, setExportMessage] = useState<string | null>(null);

  const ast = astState.data;
  const rootTree = useMemo(() => (ast ? buildAstTree(ast) : null), [ast]);
  const defaultCollapsed = useMemo(
    () => (rootTree ? getDefaultCollapsedIds(rootTree) : new Set<string>()),
    [rootTree],
  );
  const effectiveCollapsed = userCollapsedIds ?? defaultCollapsed;

  const layout = useMemo(
    () => (rootTree ? layoutTidyTree(rootTree, effectiveCollapsed, nodeRenderBudget) : null),
    [rootTree, effectiveCollapsed, nodeRenderBudget],
  );

  const selectedNode = useMemo(() => {
    if (!rootTree) return null;
    return findTreeNodeById(rootTree, selectedNodeId) ?? rootTree;
  }, [rootTree, selectedNodeId]);

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const matchedCount = useMemo(() => {
    if (!layout || !normalizedQuery) return 0;
    return layout.nodes.filter((n) => doesAstNodeMatchQuery(n.node, normalizedQuery)).length;
  }, [layout, normalizedQuery]);

  if (astState.status === 'idle' || astState.status === 'loading') {
    return (
      <SectionCard title="Syntax tree" subtitle="Typed DSL Abstract Syntax Tree">
        <LoadingSkeleton label={`Loading AST for run ${selectedRunId}…`} rows={4} />
      </SectionCard>
    );
  }

  if (astState.status === 'unavailable') {
    return (
      <SectionCard title="Syntax tree" subtitle="Typed DSL Abstract Syntax Tree">
        <EmptyState
          title="AST Unavailable"
          description={
            astState.message ??
            `AST is unavailable for run ${selectedRunId} (compilation may have halted at an earlier stage).`
          }
        />
      </SectionCard>
    );
  }

  if (astState.status === 'error') {
    return (
      <SectionCard title="Syntax tree" subtitle="Typed DSL Abstract Syntax Tree">
        <ErrorState
          title="Unable to load AST:"
          message={astState.message ?? 'Unexpected server error.'}
          onRetry={onRetry}
        />
      </SectionCard>
    );
  }

  if (!ast || !rootTree || !layout) {
    return null;
  }

  const toggleNodeCollapse = (nodeId: string): void => {
    setUserCollapsedIds((prev) => {
      const next = new Set(prev ?? defaultCollapsed);
      if (next.has(nodeId)) {
        next.delete(nodeId);
      } else {
        next.add(nodeId);
      }
      return next;
    });
  };

  const collapseDeeperLevels = (): void => {
    const next = new Set<string>();
    for (const child of rootTree.children) {
      if (child.children.length > 0) {
        next.add(child.id);
      }
    }
    setUserCollapsedIds(next);
  };

  const expandAll = (): void => {
    setUserCollapsedIds(new Set());
  };

  const fitView = (): void => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const adjustZoom = (delta: number): void => {
    setZoom((prev) => Math.min(2.2, Math.max(0.45, Number((prev + delta).toFixed(2)))));
  };

  const handleCanvasWheel = (e: WheelEvent<HTMLDivElement>): void => {
    e.preventDefault();
    adjustZoom(e.deltaY < 0 ? 0.1 : -0.1);
  };

  const handleCanvasPointerDown = (e: PointerEvent<HTMLDivElement>): void => {
    if ((e.target as HTMLElement).closest('button, [data-interactive="true"]')) {
      return;
    }
    dragOriginRef.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
  };

  const handleCanvasPointerMove = (e: PointerEvent<HTMLDivElement>): void => {
    const origin = dragOriginRef.current;
    if (!origin) return;
    setPan({
      x: origin.panX + (e.clientX - origin.x),
      y: origin.panY + (e.clientY - origin.y),
    });
  };

  const handleCanvasPointerEnd = (): void => {
    dragOriginRef.current = null;
  };

  const handleCanvasKeyDown = (e: KeyboardEvent<HTMLDivElement>): void => {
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

  const serializeSvgMarkup = (): string | null => {
    const svgEl = svgRef.current;
    if (!svgEl || typeof XMLSerializer === 'undefined') {
      return null;
    }
    const clone = svgEl.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', String(layout.width));
    clone.setAttribute('height', String(layout.height));
    return new XMLSerializer().serializeToString(clone);
  };

  const handleExportSvg = (): void => {
    const markup = serializeSvgMarkup();
    if (!markup) {
      setExportMessage('SVG export is only available in Graph view.');
      return;
    }
    const blob = new Blob([markup], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `policy-ast-${selectedRunId.slice(0, 8)}.svg`;
    link.click();
    URL.revokeObjectURL(url);
    setExportMessage('Exported SVG.');
  };

  const handleExportPng = (): void => {
    const markup = serializeSvgMarkup();
    if (!markup) {
      setExportMessage('PNG export is only available in Graph view.');
      return;
    }
    const blob = new Blob([markup], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = layout.width * 2;
      canvas.height = layout.height * 2;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.fillStyle = '#FFFFFF';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.scale(2, 2);
        ctx.drawImage(img, 0, 0);
        const pngUrl = canvas.toDataURL('image/png');
        const link = document.createElement('a');
        link.href = pngUrl;
        link.download = `policy-ast-${selectedRunId.slice(0, 8)}.png`;
        link.click();
        setExportMessage('Exported PNG.');
      }
      URL.revokeObjectURL(url);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      setExportMessage('Unable to render PNG in this browser.');
    };
    img.src = url;
  };

  const handleCopyAstJson = async (): Promise<void> => {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopyStatus('failed');
      return;
    }
    try {
      await navigator.clipboard.writeText(JSON.stringify(ast, null, 2));
      setCopyStatus('copied');
      setTimeout(() => setCopyStatus('idle'), 2000);
    } catch {
      setCopyStatus('failed');
    }
  };

  return (
    <SectionCard
      title="Syntax tree"
      subtitle={`PolicyAST · ${ast.nodeCount} node(s) · ${layout.visibleNodeCount} rendered`}
      actions={
        <div className="logs-ast-actions">
          <div className="logs-segmented" role="group" aria-label="Syntax tree view mode">
            <button
              type="button"
              className={`logs-chip${viewMode === 'graph' ? ' logs-chip-active' : ''}`}
              aria-pressed={viewMode === 'graph'}
              onClick={() => setViewMode('graph')}
            >
              Graph
            </button>
            <button
              type="button"
              className={`logs-chip${viewMode === 'outline' ? ' logs-chip-active' : ''}`}
              aria-pressed={viewMode === 'outline'}
              onClick={() => setViewMode('outline')}
            >
              Outline
            </button>
          </div>
          <StatusBadge status={ast.decision ?? (ast.ok ? 'PROCEED' : 'BLOCK')} />
        </div>
      }
    >
      {ast.hitlRequired && ast.candidates && ast.candidates.length > 0 ? (
        <div className="logs-hitl-note" role="status">
          <strong>AST incomplete (HITL required):</strong>{' '}
          {ast.candidates.map((c) => `${c.id}: ${c.candidateText}`).join(' · ')}
        </div>
      ) : null}

      <div className="logs-toolbar">
        <div className="logs-search-wrap">
          <label htmlFor={searchInputId} className="logs-sr-only">
            Search syntax tree nodes
          </label>
          <input
            id={searchInputId}
            type="search"
            className="logs-search-input"
            aria-label="Search syntax tree nodes"
            placeholder="Highlight node type or value…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
        <div className="logs-ast-toolbar-btns">
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={collapseDeeperLevels}
          >
            Collapse leaves
          </button>
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={expandAll}
          >
            Expand all
          </button>
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={handleExportSvg}
          >
            Export SVG
          </button>
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={handleExportPng}
          >
            Export PNG
          </button>
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={() => void handleCopyAstJson()}
          >
            {copyStatus === 'copied'
              ? 'Copied JSON'
              : copyStatus === 'failed'
                ? 'Copy unavailable'
                : 'Copy JSON'}
          </button>
        </div>
      </div>

      {normalizedQuery ? (
        <div className="logs-ast-status-line">
          {matchedCount} matching node{matchedCount === 1 ? '' : 's'} highlighted.
        </div>
      ) : null}

      {exportMessage ? <div className="logs-ast-status-line">{exportMessage}</div> : null}

      {ast.nodes.length === 0 ? (
        <EmptyState
          title="No AST nodes"
          description="AST tree is unavailable (0 constructed nodes)."
        />
      ) : viewMode === 'outline' ? (
        <ul className="logs-outline-tree" role="tree" aria-label="Abstract Syntax Tree outline">
          <AstOutlineTreeItem
            node={rootTree}
            collapsedIds={effectiveCollapsed}
            selectedNodeId={selectedNode?.id ?? 'ast-root'}
            normalizedQuery={normalizedQuery}
            onToggleCollapse={toggleNodeCollapse}
            onSelectNode={setSelectedNodeId}
          />
        </ul>
      ) : (
        <div className="logs-ast-graph-shell">
          <div className="logs-ast-zoom-bar" role="group" aria-label="Graph zoom controls">
            <button
              type="button"
              className="logs-btn logs-btn-secondary logs-btn-sm"
              aria-label="Zoom in syntax tree"
              onClick={() => adjustZoom(0.15)}
            >
              +
            </button>
            <button
              type="button"
              className="logs-btn logs-btn-secondary logs-btn-sm"
              aria-label="Zoom out syntax tree"
              onClick={() => adjustZoom(-0.15)}
            >
              -
            </button>
            <button
              type="button"
              className="logs-btn logs-btn-secondary logs-btn-sm"
              aria-label="Fit syntax tree to view"
              onClick={fitView}
            >
              Fit ({Math.round(zoom * 100)}%)
            </button>
          </div>

          <div
            className="logs-ast-canvas"
            tabIndex={0}
            role="region"
            aria-label="Interactive syntax tree graph; drag to pan, scroll or press plus and minus to zoom"
            onWheel={handleCanvasWheel}
            onPointerDown={handleCanvasPointerDown}
            onPointerMove={handleCanvasPointerMove}
            onPointerUp={handleCanvasPointerEnd}
            onPointerCancel={handleCanvasPointerEnd}
            onKeyDown={handleCanvasKeyDown}
          >
            <svg
              ref={svgRef}
              className="logs-ast-svg"
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              width={layout.width}
              height={layout.height}
              role="img"
              aria-label={`Policy AST tidy tree with ${layout.visibleNodeCount} nodes`}
              style={{
                transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                transformOrigin: 'top left',
              }}
            >
              <rect x="0" y="0" width={layout.width} height={layout.height} fill="#FFFFFF" />
              <g aria-hidden="true">
                {layout.edges.map((edge) => {
                  const midY = Math.round((edge.y1 + edge.y2) / 2);
                  return (
                    <path
                      key={edge.id}
                      d={`M ${edge.x1} ${edge.y1} C ${edge.x1} ${midY}, ${edge.x2} ${midY}, ${edge.x2} ${edge.y2}`}
                      fill="none"
                      stroke="#CBD5E1"
                      strokeWidth="1.5"
                    />
                  );
                })}
              </g>
              <g>
                {layout.nodes.map((item) => {
                  const style = CATEGORY_STYLE_MAP[item.node.category];
                  const isSelected = selectedNode?.id === item.node.id;
                  const isMatch = doesAstNodeMatchQuery(item.node, normalizedQuery);
                  const strokeColor = isSelected || isMatch ? '#2563EB' : style.stroke;
                  const strokeWidth = isSelected || isMatch ? 2.25 : 1.25;

                  return (
                    <g
                      key={item.node.id}
                      transform={`translate(${item.x}, ${item.y})`}
                      data-interactive="true"
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelectedNodeId(item.node.id)}
                    >
                      <title>
                        {`${item.node.nodeType}: ${item.node.value}${
                          item.node.line !== null
                            ? ` (Line ${item.node.line}${item.node.col !== null ? `:${item.node.col}` : ''})`
                            : ''
                        }`}
                      </title>
                      <rect
                        width={item.width}
                        height={item.height}
                        rx="8"
                        ry="8"
                        fill={style.fill}
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                      />
                      <circle cx="16" cy="18" r="8" fill={style.dot} />
                      <text
                        x="16"
                        y="22"
                        textAnchor="middle"
                        fontSize="10"
                        fontWeight="700"
                        fontFamily="system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
                        fill="#FFFFFF"
                      >
                        {style.glyph}
                      </text>
                      <text
                        x="30"
                        y="21"
                        fontSize="11"
                        fontWeight="700"
                        fontFamily="system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
                        fill={style.text}
                      >
                        {truncateText(item.node.typeLabel, 18)}
                      </text>
                      <text
                        x="12"
                        y="41"
                        fontSize="12"
                        fontWeight="600"
                        fontFamily="ui-monospace, Consolas, monospace"
                        fill="#0F172A"
                      >
                        {truncateText(item.node.title, 22)}
                      </text>
                      {item.hasChildren ? (
                        <g
                          transform={`translate(${item.width - 22}, 8)`}
                          data-interactive="true"
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleNodeCollapse(item.node.id);
                          }}
                        >
                          <rect
                            width="16"
                            height="16"
                            rx="4"
                            fill="#FFFFFF"
                            stroke="#CBD5E1"
                            strokeWidth="1"
                          />
                          <text
                            x="8"
                            y="12"
                            textAnchor="middle"
                            fontSize="11"
                            fontWeight="700"
                            fontFamily="ui-monospace, Consolas, monospace"
                            fill="#334155"
                          >
                            {item.isCollapsed ? '+' : '-'}
                          </text>
                        </g>
                      ) : null}
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>
        </div>
      )}

      {layout.truncatedCount > 0 ? (
        <div className="logs-ast-cap-banner" role="status">
          <span>
            Showing {layout.visibleNodeCount} of {layout.visibleNodeCount + layout.truncatedCount}{' '}
            expanded nodes (cap {nodeRenderBudget}).
          </span>
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={() => setNodeRenderBudget((prev) => prev + 150)}
          >
            Expand (+150)
          </button>
        </div>
      ) : null}

      {selectedNode ? (
        <div className="logs-node-details" role="region" aria-label="Selected AST node details">
          <div className="logs-node-details-header">
            <span className="logs-node-details-label">Node details</span>
            <StatusBadge
              status="INFO"
              label={selectedNode.nodeType}
              tone={selectedNode.category === 'blacklist' ? 'danger' : 'info'}
            />
          </div>
          <dl className="logs-node-kv">
            <div>
              <dt>Type</dt>
              <dd>
                <code>{selectedNode.nodeType}</code>
              </dd>
            </div>
            <div>
              <dt>Value</dt>
              <dd>
                <code>{selectedNode.value}</code>
              </dd>
            </div>
            <div>
              <dt>Position</dt>
              <dd>
                {selectedNode.line !== null
                  ? `Line ${selectedNode.line}${selectedNode.col !== null ? `:${selectedNode.col}` : ''}`
                  : 'Not provided by engine'}
              </dd>
            </div>
          </dl>
        </div>
      ) : null}

      <div className="logs-token-legend" role="region" aria-label="AST node category legend">
        <span className="logs-token-legend-label">Legend</span>
        {LEGEND_CATEGORIES.map((cat) => {
          const style = CATEGORY_STYLE_MAP[cat];
          return (
            <span
              key={cat}
              className="logs-token-pill"
              style={{ backgroundColor: style.fill, borderColor: style.stroke, color: style.text }}
            >
              {style.legendLabel}
            </span>
          );
        })}
      </div>
    </SectionCard>
  );
}

function IrViewPanel({
  selectedRunId,
  irState,
  onRetry,
  onOpenAutomata,
}: Readonly<{
  selectedRunId: string;
  irState: StageSlotState<IrStagePayload>;
  onRetry: () => void;
  onOpenAutomata: () => void;
}>) {
  const ir = irState.data;
  const groups = useMemo(() => (ir ? buildIrGroups(ir) : []), [ir]);

  if (irState.status === 'idle' || irState.status === 'loading') {
    return (
      <SectionCard
        title="Intermediate representation"
        subtitle="Canonical policy tuples & optimization metrics"
      >
        <LoadingSkeleton label={`Loading IR for run ${selectedRunId}…`} rows={4} />
      </SectionCard>
    );
  }

  if (irState.status === 'unavailable') {
    return (
      <SectionCard
        title="Intermediate representation"
        subtitle="Canonical policy tuples & optimization metrics"
      >
        <EmptyState
          title="IR Unavailable"
          description={
            irState.message ??
            `IR is unavailable for run ${selectedRunId} (compilation may have halted at an earlier stage).`
          }
        />
      </SectionCard>
    );
  }

  if (irState.status === 'error') {
    return (
      <SectionCard
        title="Intermediate representation"
        subtitle="Canonical policy tuples & optimization metrics"
      >
        <ErrorState
          title="Unable to load IR:"
          message={irState.message ?? 'Unexpected server error.'}
          onRetry={onRetry}
        />
      </SectionCard>
    );
  }

  if (!ir) {
    return null;
  }

  return (
    <SectionCard
      title="Intermediate representation"
      subtitle="Canonical rules aggregated from AST (no per-node AST IDs emitted by engine)"
      actions={<StatusBadge status={ir.decision ?? (ir.ok ? 'PROCEED' : 'BLOCK')} />}
    >
      <div className="logs-ir-summary" role="region" aria-label="IR optimization summary">
        <div>
          <span className="logs-ir-metric-label">Nodes (Orig &rarr; Opt)</span>
          <div className="logs-ir-metric-val">
            <code>
              {ir.originalNodeCount ?? 0} &rarr; {ir.optimizedNodeCount ?? 0}
            </code>
          </div>
        </div>
        <div>
          <span className="logs-ir-metric-label">Semantic Equivalence</span>
          <div className="logs-ir-metric-val">
            <StatusBadge
              status={ir.semanticEquivalence ? 'VERIFIED' : 'FAILED'}
              label={ir.semanticEquivalence ? 'Verified (true)' : 'False'}
            />
          </div>
        </div>
      </div>

      {groups.length === 0 ? (
        <EmptyState
          title="No IR rule groups"
          description="No canonical rule tuples were included in this IR stage payload."
        />
      ) : (
        <div className="logs-ir-groups">
          {groups.map((group) => {
            const style = CATEGORY_STYLE_MAP[group.category];
            return (
              <div key={group.id} className="logs-ir-group-card">
                <div className="logs-ir-group-header">
                  <span className="logs-ir-group-title">{group.title}</span>
                  <span
                    className="logs-token-pill"
                    style={{
                      backgroundColor: style.fill,
                      borderColor: style.stroke,
                      color: style.text,
                    }}
                  >
                    {group.rules.length}
                  </span>
                </div>
                <table className="logs-table logs-ir-table">
                  <thead>
                    <tr>
                      <th scope="col">Category</th>
                      <th scope="col">Rule</th>
                      <th scope="col">Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {group.rules.map((entry) => (
                      <tr key={entry.id}>
                        <td>{entry.category}</td>
                        <td>{entry.rule}</td>
                        <td>
                          <code>{entry.value}</code>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          })}
        </div>
      )}

      <div className="logs-ir-automata-box">
        <div>
          <strong>Automata Reference:</strong>{' '}
          {ir.automata?.available ? (
            <>
              <code>{ir.automata.fetchUrl}</code>
              {ir.automata.metrics ? (
                <span className="logs-ir-automata-meta">
                  {' '}
                  (NFA {ir.automata.metrics.nfaStateCount} &rarr; Raw{' '}
                  {ir.automata.metrics.rawDfaStateCount} &rarr; Min{' '}
                  {ir.automata.metrics.minDfaStateCount})
                </span>
              ) : null}
            </>
          ) : (
            <span>Not provided by engine</span>
          )}
        </div>
        {ir.automata?.available ? (
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            onClick={onOpenAutomata}
          >
            Lazy-load Automata DFA
          </button>
        ) : null}
      </div>

      <RawJsonDrawer data={ir} title="Raw IR JSON" />
    </SectionCard>
  );
}

export function AstIrSubPanel({
  selectedRunId,
  astState,
  irState,
  onRetryAst,
  onRetryIr,
  onOpenAutomata,
}: Readonly<AstIrSubPanelProps>) {
  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="No pipeline run selected yet. Compile a policy in the Compiler tab or choose a saved run above to load AST & IR."
        />
      </div>
    );
  }

  return (
    <div className="logs-kit">
      <div className="logs-ast-ir-grid">
        <SyntaxTreePanel selectedRunId={selectedRunId} astState={astState} onRetry={onRetryAst} />
        <IrViewPanel
          selectedRunId={selectedRunId}
          irState={irState}
          onRetry={onRetryIr}
          onOpenAutomata={onOpenAutomata}
        />
      </div>
    </div>
  );
}
