import type { AutomataDfaState, AutomataStagePayload } from '@/lib/compiler/pipeline-client';

export const MAX_VISIBLE_DFA_STATES = 40;
export const DFA_NODE_RADIUS = 24;
export const DFA_LAYER_GAP = 108;
export const DFA_ROW_GAP = 40;
export const DFA_CANVAS_PADDING = 48;

export interface NormalizedDfaEdge {
  readonly from: number;
  readonly to: number;
  readonly symbols: readonly number[];
  readonly isDefault?: boolean;
  readonly symbolClass: string;
}

export interface DfaTransitionRow {
  readonly id: string;
  readonly stateId: number;
  readonly symbolClass: string;
  readonly nextStateId: number;
  readonly symbolCount: number;
}

export interface PositionedDfaNode {
  readonly id: number;
  readonly isStart: boolean;
  readonly isAccepting: boolean;
  readonly isRejectState: boolean;
  readonly layer: number;
  readonly x: number;
  readonly y: number;
}

export interface PositionedDfaEdge {
  readonly id: string;
  readonly from: number;
  readonly to: number;
  readonly symbolClass: string;
  readonly isSelfLoop: boolean;
  readonly hasReverseEdge: boolean;
  readonly pathD: string;
  readonly labelX: number;
  readonly labelY: number;
}

export interface DfaLayoutResult {
  readonly nodes: readonly PositionedDfaNode[];
  readonly edges: readonly PositionedDfaEdge[];
  readonly width: number;
  readonly height: number;
  readonly totalStates: number;
  readonly visibleStateCount: number;
  readonly isFocusMode: boolean;
  readonly focusStateId: number;
}

export interface DfaMetricsSummary {
  readonly dfaStates: number;
  readonly explicitTransitionsCount: number;
  readonly alphabetSize: number;
  readonly acceptingStatesCount: number;
  readonly rejectStatesCount: number;
  readonly nfaStateCount: number | null;
}

function formatAsciiChar(code: number): string {
  if (code === 32) return 'space';
  if (code === 9) return '\\t';
  if (code === 10) return '\\n';
  if (code === 13) return '\\r';
  if (code >= 33 && code <= 126) return String.fromCharCode(code);
  return `0x${code.toString(16).padStart(2, '0')}`;
}

function hasFullRange(set: ReadonlySet<number>, start: number, end: number): boolean {
  for (let c = start; c <= end; c += 1) {
    if (!set.has(c)) return false;
  }
  return true;
}

const SPECIAL_ASCII_CODES: readonly number[] = (() => {
  const codes: number[] = [];
  for (let c = 33; c <= 47; c += 1) codes.push(c);
  for (let c = 58; c <= 64; c += 1) codes.push(c);
  for (let c = 91; c <= 96; c += 1) codes.push(c);
  for (let c = 123; c <= 126; c += 1) codes.push(c);
  return codes;
})();

/**
 * Groups ASCII symbol codes into readable classes ("a-z", "A-Z", "0-9", "special")
 * ONLY when all symbols in that class are genuinely present; otherwise displays real symbols.
 */
export function formatSymbolClassLabel(codes: readonly number[]): string {
  if (codes.length === 0) {
    return 'ε';
  }
  const unique = Array.from(new Set(codes)).sort((a, b) => a - b);
  const codeSet = new Set(unique);
  const parts: string[] = [];

  if (hasFullRange(codeSet, 97, 122)) {
    parts.push('a-z');
    for (let c = 97; c <= 122; c += 1) codeSet.delete(c);
  }
  if (hasFullRange(codeSet, 65, 90)) {
    parts.push('A-Z');
    for (let c = 65; c <= 90; c += 1) codeSet.delete(c);
  }
  if (hasFullRange(codeSet, 48, 57)) {
    parts.push('0-9');
    for (let c = 48; c <= 57; c += 1) codeSet.delete(c);
  }
  if (SPECIAL_ASCII_CODES.every((c) => codeSet.has(c))) {
    parts.push('special');
    for (const c of SPECIAL_ASCII_CODES) codeSet.delete(c);
  }

  const remaining = Array.from(codeSet).sort((a, b) => a - b);
  if (remaining.length > 0) {
    if (remaining.length <= 4) {
      for (const c of remaining) {
        parts.push(formatAsciiChar(c));
      }
    } else {
      parts.push(
        `${formatAsciiChar(remaining[0]!)}, ${formatAsciiChar(remaining[1]!)} (+${remaining.length - 2})`,
      );
    }
  }

  return parts.join(', ');
}

export function extractStateTransitionPairs(
  state: AutomataDfaState,
): Array<readonly [number, number]> {
  const pairs: Array<readonly [number, number]> = [];
  const raw = state.transitions;
  if (!raw) {
    return pairs;
  }

  if (Array.isArray(raw)) {
    for (const entry of raw) {
      if (
        Array.isArray(entry) &&
        entry.length >= 2 &&
        typeof entry[0] === 'number' &&
        typeof entry[1] === 'number'
      ) {
        pairs.push([entry[0], entry[1]]);
      }
    }
    return pairs;
  }

  if (typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      const code = Number.parseInt(k, 10);
      if (Number.isFinite(code) && typeof v === 'number' && Number.isFinite(v)) {
        pairs.push([code, v]);
      }
    }
  }

  return pairs;
}

export function summarizeDfaMetrics(payload: AutomataStagePayload): DfaMetricsSummary {
  const dfa = payload.dfa;
  const states = dfa?.states ?? [];
  let explicitTransitionsCount = 0;
  const alphabetCodes = new Set<number>();

  for (const st of states) {
    const pairs = extractStateTransitionPairs(st);
    explicitTransitionsCount += pairs.length;
    for (const [code] of pairs) {
      alphabetCodes.add(code);
    }
  }

  const acceptingFromList = dfa?.acceptingStates?.length;
  const acceptingFromStates = states.filter((s) => s.isAccepting === true).length;
  const rejectFromList = dfa?.rejectStates?.length;
  const rejectFromStates = states.filter((s) => s.isRejectState === true).length;

  return {
    dfaStates: dfa?.stateCount ?? states.length,
    explicitTransitionsCount,
    alphabetSize: alphabetCodes.size,
    acceptingStatesCount: acceptingFromList ?? acceptingFromStates,
    rejectStatesCount: rejectFromList ?? rejectFromStates,
    nfaStateCount:
      typeof payload.metrics?.nfaStateCount === 'number' ? payload.metrics.nfaStateCount : null,
  };
}

export function buildMergedStateEdges(states: readonly AutomataDfaState[]): NormalizedDfaEdge[] {
  const edges: NormalizedDfaEdge[] = [];

  for (const st of states) {
    const pairs = extractStateTransitionPairs(st);
    const byTarget = new Map<number, number[]>();
    for (const [code, nextId] of pairs) {
      const list = byTarget.get(nextId) ?? [];
      list.push(code);
      byTarget.set(nextId, list);
    }
    const sortedTargets = Array.from(byTarget.keys()).sort((a, b) => a - b);
    for (const target of sortedTargets) {
      const syms = byTarget.get(target)!;
      edges.push({
        from: st.id,
        to: target,
        symbols: syms,
        symbolClass: formatSymbolClassLabel(syms),
      });
    }
    if (
      typeof st.defaultTransition === 'number' &&
      Number.isFinite(st.defaultTransition) &&
      (pairs.length === 0 || st.defaultTransition !== st.id)
    ) {
      edges.push({
        from: st.id,
        to: st.defaultTransition,
        symbols: [],
        isDefault: true,
        symbolClass: pairs.length === 0 ? 'all ASCII (default)' : 'other ASCII (default)',
      });
    }
  }

  return edges;
}

export function buildTransitionTableRows(states: readonly AutomataDfaState[]): DfaTransitionRow[] {
  const merged = buildMergedStateEdges(states);
  return merged.map((edge, idx) => ({
    id: `${edge.from}->${edge.to}-${idx}`,
    stateId: edge.from,
    symbolClass: edge.symbolClass,
    nextStateId: edge.to,
    symbolCount: edge.symbols.length,
  }));
}

/**
 * Computes a left-to-right layered DFA diagram layout.
 * Caps rendered states at `maxVisibleStates` (default 40): when larger, switches to focus mode
 * centered on `focusStateId` with neighbors up to depth 2.
 */
export function layoutDfaDiagram(
  dfa: NonNullable<AutomataStagePayload['dfa']>,
  requestedFocusStateId?: number,
  maxVisibleStates = MAX_VISIBLE_DFA_STATES,
): DfaLayoutResult {
  const allStates = dfa.states ?? [];
  const stateMap = new Map<number, AutomataDfaState>();
  for (const st of allStates) {
    stateMap.set(st.id, st);
  }

  if (allStates.length === 0) {
    return {
      nodes: [],
      edges: [],
      width: 240,
      height: 160,
      totalStates: dfa.stateCount ?? 0,
      visibleStateCount: 0,
      isFocusMode: false,
      focusStateId: dfa.startState ?? 0,
    };
  }

  const startId = stateMap.has(dfa.startState) ? dfa.startState : allStates[0]!.id;
  const focusId =
    requestedFocusStateId !== undefined && stateMap.has(requestedFocusStateId)
      ? requestedFocusStateId
      : startId;
  const isFocusMode = allStates.length > maxVisibleStates;

  const acceptingSet = new Set<number>(dfa.acceptingStates ?? []);
  const rejectSet = new Set<number>(dfa.rejectStates ?? []);

  // Build adjacency list from explicit transitions (+ defaultTransition for reachability)
  const adjacency = new Map<number, number[]>();
  for (const st of allStates) {
    const targets = new Set<number>();
    for (const [, nextId] of extractStateTransitionPairs(st)) {
      if (stateMap.has(nextId)) targets.add(nextId);
    }
    if (typeof st.defaultTransition === 'number' && stateMap.has(st.defaultTransition)) {
      targets.add(st.defaultTransition);
    }
    adjacency.set(
      st.id,
      Array.from(targets).sort((a, b) => a - b),
    );
  }

  const visibleOrder: number[] = [];
  const layerMap = new Map<number, number>();

  if (isFocusMode) {
    // BFS up to depth 2 from focusId, capped at maxVisibleStates
    const queue: Array<{ readonly id: number; readonly depth: number }> = [{ id: focusId, depth: 0 }];
    layerMap.set(focusId, 0);
    visibleOrder.push(focusId);

    while (queue.length > 0 && visibleOrder.length < maxVisibleStates) {
      const current = queue.shift()!;
      if (current.depth >= 2) {
        continue;
      }
      const neighbors = adjacency.get(current.id) ?? [];
      for (const nextId of neighbors) {
        if (visibleOrder.length >= maxVisibleStates) {
          break;
        }
        if (!layerMap.has(nextId)) {
          layerMap.set(nextId, current.depth + 1);
          visibleOrder.push(nextId);
          queue.push({ id: nextId, depth: current.depth + 1 });
        }
      }
    }
  } else {
    // Full BFS layering from startId, then any unreachable states
    const queue: number[] = [startId];
    layerMap.set(startId, 0);
    visibleOrder.push(startId);

    while (queue.length > 0) {
      const current = queue.shift()!;
      const curLayer = layerMap.get(current)!;
      for (const nextId of adjacency.get(current) ?? []) {
        if (!layerMap.has(nextId)) {
          layerMap.set(nextId, curLayer + 1);
          visibleOrder.push(nextId);
          queue.push(nextId);
        }
      }
    }
    for (const st of allStates) {
      if (!layerMap.has(st.id)) {
        layerMap.set(st.id, 0);
        visibleOrder.push(st.id);
      }
    }
  }

  const visibleSet = new Set<number>(visibleOrder);

  // Group nodes by layer for balanced vertical positioning
  const nodesByLayer = new Map<number, number[]>();
  let maxLayer = 0;
  let maxRowsInLayer = 1;
  for (const id of visibleOrder) {
    const layer = layerMap.get(id) ?? 0;
    if (layer > maxLayer) maxLayer = layer;
    const list = nodesByLayer.get(layer) ?? [];
    list.push(id);
    nodesByLayer.set(layer, list);
    if (list.length > maxRowsInLayer) maxRowsInLayer = list.length;
  }

  const colStep = DFA_NODE_RADIUS * 2 + DFA_LAYER_GAP;
  const rowStep = DFA_NODE_RADIUS * 2 + DFA_ROW_GAP;
  const contentHeight = Math.max(DFA_NODE_RADIUS * 2, (maxRowsInLayer - 1) * rowStep + DFA_NODE_RADIUS * 2);
  const width = Math.max(320, DFA_CANVAS_PADDING * 2 + maxLayer * colStep + DFA_NODE_RADIUS * 2 + 32);
  const height = Math.max(200, DFA_CANVAS_PADDING * 2 + contentHeight);

  const positionedNodes: PositionedDfaNode[] = [];
  const posById = new Map<number, PositionedDfaNode>();

  for (let layer = 0; layer <= maxLayer; layer += 1) {
    const ids = nodesByLayer.get(layer) ?? [];
    const layerHeight = (ids.length - 1) * rowStep;
    const startY = DFA_CANVAS_PADDING + Math.round((contentHeight - layerHeight) / 2);
    const x = DFA_CANVAS_PADDING + 24 + layer * colStep;

    ids.forEach((id, rowIdx) => {
      const raw = stateMap.get(id)!;
      const isRejectState = raw.isRejectState ?? rejectSet.has(id);
      const isAccepting = raw.isAccepting ?? (!isRejectState && acceptingSet.has(id));
      const pNode: PositionedDfaNode = {
        id,
        isStart: id === dfa.startState,
        isAccepting,
        isRejectState,
        layer,
        x,
        y: startY + rowIdx * rowStep,
      };
      positionedNodes.push(pNode);
      posById.set(id, pNode);
    });
  }

  // Merge edges strictly between visible states
  const visibleStates = visibleOrder.map((id) => stateMap.get(id)!);
  const mergedEdges = buildMergedStateEdges(visibleStates).filter(
    (e) => visibleSet.has(e.from) && visibleSet.has(e.to),
  );
  const edgeKeys = new Set(mergedEdges.map((e) => `${e.from}->${e.to}`));

  const positionedEdges: PositionedDfaEdge[] = mergedEdges.map((edge, idx) => {
    const src = posById.get(edge.from)!;
    const dst = posById.get(edge.to)!;
    const isSelfLoop = edge.from === edge.to;

    if (isSelfLoop) {
      const r = DFA_NODE_RADIUS;
      const x1 = src.x - 10;
      const y1 = src.y - r + 2;
      const x2 = src.x + 10;
      const y2 = src.y - r + 2;
      const pathD = `M ${x1} ${y1} C ${src.x - 24} ${src.y - r - 38}, ${src.x + 24} ${src.y - r - 38}, ${x2} ${y2}`;
      return {
        id: `${edge.from}->${edge.to}-${idx}`,
        from: edge.from,
        to: edge.to,
        symbolClass: edge.symbolClass,
        isSelfLoop: true,
        hasReverseEdge: false,
        pathD,
        labelX: src.x,
        labelY: src.y - r - 30,
      };
    }

    const hasReverseEdge = edgeKeys.has(`${edge.to}->${edge.from}`);
    const dx = dst.x - src.x;
    const dy = dst.y - src.y;
    const dist = Math.hypot(dx, dy) || 1;
    const ux = dx / dist;
    const uy = dy / dist;
    const nx = -uy;
    const ny = ux;

    const startX = Math.round(src.x + ux * DFA_NODE_RADIUS);
    const startY = Math.round(src.y + uy * DFA_NODE_RADIUS);
    const endX = Math.round(dst.x - ux * (DFA_NODE_RADIUS + 4));
    const endY = Math.round(dst.y - uy * (DFA_NODE_RADIUS + 4));

    const curveOffset = hasReverseEdge ? 24 : src.layer === dst.layer ? 28 : 12;
    const ctrlX = Math.round((startX + endX) / 2 + nx * curveOffset);
    const ctrlY = Math.round((startY + endY) / 2 + ny * curveOffset);
    const labelX = Math.round(0.25 * startX + 0.5 * ctrlX + 0.25 * endX);
    const labelY = Math.round(0.25 * startY + 0.5 * ctrlY + 0.25 * endY - 4);

    return {
      id: `${edge.from}->${edge.to}-${idx}`,
      from: edge.from,
      to: edge.to,
      symbolClass: edge.symbolClass,
      isSelfLoop: false,
      hasReverseEdge,
      pathD: `M ${startX} ${startY} Q ${ctrlX} ${ctrlY} ${endX} ${endY}`,
      labelX,
      labelY,
    };
  });

  return {
    nodes: positionedNodes,
    edges: positionedEdges,
    width,
    height,
    totalStates: dfa.stateCount ?? allStates.length,
    visibleStateCount: positionedNodes.length,
    isFocusMode,
    focusStateId: focusId,
  };
}
