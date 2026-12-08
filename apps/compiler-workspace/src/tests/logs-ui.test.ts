import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import type { PipelineRunSummaryItem, PipelineTelemetryItem } from '../lib/compiler/pipeline-client.ts';

const nextDir = path.resolve(process.cwd(), '.next');
fs.mkdirSync(nextDir, { recursive: true });
const tempDir = fs.mkdtempSync(path.join(nextDir, 'logs-ui-test-'));
const srcRoot = path.resolve(process.cwd(), 'src');

function transpileModule(relFile: string): string {
  const absSource = path.join(srcRoot, relFile);
  let source = fs.readFileSync(absSource, 'utf8');
  source = source
    .replaceAll("from '@/lib/", `from '${pathToFileURL(path.join(srcRoot, 'lib')).href}/`)
    .replaceAll("from '@/db/", `from '${pathToFileURL(path.join(srcRoot, 'db')).href}/`)
    .replaceAll("from './ui'", "from './ui/index.mjs'")
    .replace(/(from\s+['"]\.\.?\/[^'"]+)(['"])/g, (match, spec: string, quote: string) => {
      if (spec.endsWith('.mjs') || spec.endsWith('.ts') || spec.endsWith('.json')) {
        return match;
      }
      if (spec.includes('/lib/') || spec.includes('/db/')) {
        return `${spec}.ts${quote}`;
      }
      return `${spec}.mjs${quote}`;
    })
    .replace(/(from\s+['"]file:\/\/[^'"]+\/lib\/[^'"]+)(['"])/g, '$1.ts$2');

  const out = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2023,
      jsx: ts.JsxEmit.ReactJSX,
    },
  });
  const outPath = path.join(tempDir, relFile.replace(/\.tsx?$/, '.mjs'));
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, out.outputText, 'utf8');
  return pathToFileURL(outPath).href;
}

transpileModule(path.join('components', 'LogsStageViewers.tsx'));
const statusBadgeUrl = transpileModule(path.join('components', 'logs', 'ui', 'StatusBadge.tsx'));
const sectionCardUrl = transpileModule(path.join('components', 'logs', 'ui', 'SectionCard.tsx'));
const kpiTileUrl = transpileModule(path.join('components', 'logs', 'ui', 'KpiTile.tsx'));
const emptyStateUrl = transpileModule(path.join('components', 'logs', 'ui', 'EmptyState.tsx'));
const errorStateUrl = transpileModule(path.join('components', 'logs', 'ui', 'ErrorState.tsx'));
const loadingSkeletonUrl = transpileModule(
  path.join('components', 'logs', 'ui', 'LoadingSkeleton.tsx'),
);
const rawJsonDrawerUrl = transpileModule(path.join('components', 'logs', 'ui', 'RawJsonDrawer.tsx'));
transpileModule(path.join('components', 'logs', 'ui', 'index.ts'));
const telemetrySubPanelUrl = transpileModule(path.join('components', 'logs', 'TelemetrySubPanel.tsx'));
const tokensSubPanelUrl = transpileModule(path.join('components', 'logs', 'TokensSubPanel.tsx'));
const astTreeLayoutUrl = transpileModule(path.join('components', 'logs', 'ast-tree-layout.ts'));
const astIrSubPanelUrl = transpileModule(path.join('components', 'logs', 'AstIrSubPanel.tsx'));
const dfaLayoutUrl = transpileModule(path.join('components', 'logs', 'dfa-layout.ts'));
const automataSubPanelUrl = transpileModule(path.join('components', 'logs', 'AutomataSubPanel.tsx'));
const codeTokenizerUrl = transpileModule(path.join('components', 'logs', 'code-tokenizer.ts'));
const generatedCodeSubPanelUrl = transpileModule(
  path.join('components', 'logs', 'GeneratedCodeSubPanel.tsx'),
);
const securityMapperUrl = transpileModule(path.join('components', 'logs', 'security-mapper.ts'));
const securitySubPanelUrl = transpileModule(path.join('components', 'logs', 'SecuritySubPanel.tsx'));
const blocklistBloomSubPanelUrl = transpileModule(
  path.join('components', 'logs', 'BlocklistBloomSubPanel.tsx'),
);
const testResultsMapperUrl = transpileModule(
  path.join('components', 'logs', 'test-results-mapper.ts'),
);
const testResultsSubPanelUrl = transpileModule(
  path.join('components', 'logs', 'TestResultsSubPanel.tsx'),
);

const { StatusBadge } = (await import(statusBadgeUrl)) as {
  StatusBadge: React.ComponentType<Record<string, unknown>>;
};
const { SectionCard } = (await import(sectionCardUrl)) as {
  SectionCard: React.ComponentType<Record<string, unknown>>;
};
const { KpiTile } = (await import(kpiTileUrl)) as {
  KpiTile: React.ComponentType<Record<string, unknown>>;
};
const { EmptyState } = (await import(emptyStateUrl)) as {
  EmptyState: React.ComponentType<Record<string, unknown>>;
};
const { ErrorState } = (await import(errorStateUrl)) as {
  ErrorState: React.ComponentType<Record<string, unknown>>;
};
const { LoadingSkeleton } = (await import(loadingSkeletonUrl)) as {
  LoadingSkeleton: React.ComponentType<Record<string, unknown>>;
};
const { RawJsonDrawer } = (await import(rawJsonDrawerUrl)) as {
  RawJsonDrawer: React.ComponentType<Record<string, unknown>>;
};
const { TelemetrySubPanel } = (await import(telemetrySubPanelUrl)) as {
  TelemetrySubPanel: React.ComponentType<Record<string, unknown>>;
};
const { TokensSubPanel } = (await import(tokensSubPanelUrl)) as {
  TokensSubPanel: React.ComponentType<Record<string, unknown>>;
};
const {
  buildAstTree,
  buildIrGroups,
  getDefaultCollapsedIds,
  layoutTidyTree,
  MAX_RENDERED_AST_NODES,
} = (await import(astTreeLayoutUrl)) as {
  buildAstTree: (ast: unknown) => { id: string; children: Array<{ id: string }> };
  buildIrGroups: (ir: unknown) => Array<{ id: string; title: string; rules: unknown[] }>;
  getDefaultCollapsedIds: (root: unknown) => Set<string>;
  layoutTidyTree: (
    root: unknown,
    collapsed: ReadonlySet<string>,
    maxNodes?: number,
  ) => {
    nodes: Array<{ x: number; y: number; width: number; height: number; node: { depth: number } }>;
    edges: Array<{ id: string }>;
    width: number;
    height: number;
    totalTreeNodes: number;
    visibleNodeCount: number;
    truncatedCount: number;
  };
  MAX_RENDERED_AST_NODES: number;
};
const { AstIrSubPanel } = (await import(astIrSubPanelUrl)) as {
  AstIrSubPanel: React.ComponentType<Record<string, unknown>>;
};
const {
  buildTransitionTableRows,
  formatSymbolClassLabel,
  layoutDfaDiagram,
  MAX_VISIBLE_DFA_STATES,
  summarizeDfaMetrics,
} = (await import(dfaLayoutUrl)) as {
  formatSymbolClassLabel: (codes: readonly number[]) => string;
  summarizeDfaMetrics: (payload: unknown) => {
    dfaStates: number;
    explicitTransitionsCount: number;
    alphabetSize: number;
    acceptingStatesCount: number;
    nfaStateCount: number | null;
  };
  buildTransitionTableRows: (states: unknown[]) => Array<{ stateId: number; symbolClass: string; nextStateId: number }>;
  layoutDfaDiagram: (
    dfa: unknown,
    focusStateId?: number,
    maxVisibleStates?: number,
  ) => {
    nodes: Array<{ id: number; isStart: boolean; isAccepting: boolean }>;
    edges: Array<{ id: string; isSelfLoop: boolean; symbolClass: string }>;
    totalStates: number;
    visibleStateCount: number;
    isFocusMode: boolean;
  };
  MAX_VISIBLE_DFA_STATES: number;
};
const { AutomataSubPanel } = (await import(automataSubPanelUrl)) as {
  AutomataSubPanel: React.ComponentType<Record<string, unknown>>;
};
const { formatCodeByteSize, tokenizeCodeLines } = (await import(codeTokenizerUrl)) as {
  formatCodeByteSize: (bytes: number | null | undefined) => string;
  tokenizeCodeLines: (
    lines: readonly string[],
    language: 'cpp' | 'json',
  ) => Array<Array<{ kind: string; text: string }>>;
};
const { GeneratedCodeSubPanel } = (await import(generatedCodeSubPanelUrl)) as {
  GeneratedCodeSubPanel: React.ComponentType<Record<string, unknown>>;
};
const { buildSecuritySummary } = (await import(securityMapperUrl)) as {
  buildSecuritySummary: (input: {
    guard: unknown;
    audit: unknown;
    evaluate: unknown;
  }) => {
    verdictTone: string;
    verdictStatus: string;
    detectionsCount: number;
    highestRiskLabel: string | null;
    findings: Array<{ category: string; severity: string; sourceStage: string }>;
    findingsByCategory: Array<{ category: string; count: number }>;
  };
};
const { BlocklistBloomSubPanel } = (await import(blocklistBloomSubPanelUrl)) as {
  BlocklistBloomSubPanel: React.ComponentType<Record<string, unknown>>;
};
const { SecuritySubPanel } = (await import(securitySubPanelUrl)) as {
  SecuritySubPanel: React.ComponentType<Record<string, unknown>>;
};
const { buildTestResultsChartData, extractMaskedCaseInput, maskCaseDescription } = (await import(
  testResultsMapperUrl
)) as {
  extractMaskedCaseInput: (tc: Record<string, unknown>) => string;
  maskCaseDescription: (description: string | undefined) => string;
  buildTestResultsChartData: (
    payload: unknown,
    selectedSuite: 'curated' | 'stress',
  ) => {
    isStress: boolean;
    honestSuiteLabel: string;
    totalCases: number;
    matchedCount: number;
    mismatchCount: number;
    passRate: number;
    passPct: number;
    failPct: number;
    categories: Array<{ category: string; total: number; passed: number; failed: number }>;
  } | null;
};
const { TestResultsSubPanel } = (await import(testResultsSubPanelUrl)) as {
  TestResultsSubPanel: React.ComponentType<Record<string, unknown>>;
};

const REAL_TELEMETRY_SAMPLE: readonly PipelineTelemetryItem[] = [
  {
    agentId: 'AGENT-00-INPUT-GUARD',
    stage: 'OBSERVE',
    observation: 'Scanning policy stream.',
    decision: 'Policy adheres to baseline specification',
    actionTaken: 'FORWARD_TO_LEXER',
    evidence: 'None - Policy adheres to secure DSL specification',
    confidence: 0.99,
    resultStatus: 'CLEAN_POLICY',
    timestamp: '2026-12-08 17:11:22.541',
  },
  {
    agentId: 'AGENT-01-LEXER',
    stage: 'DECIDE',
    observation: 'All tokens conform.',
    decision: 'Pass token stream to Parser Agent.',
    actionTaken: 'APPROVE_TOKEN_STREAM',
    evidence: '100% lexical match across 40 tokens.',
    confidence: 1,
    resultStatus: 'PASS',
    timestamp: '2026-12-08 17:11:22.544',
  },
  {
    agentId: 'AGENT-02-SYNTAX',
    stage: 'VERIFY',
    observation: 'Checking AST completeness.',
    decision: 'Typed AST verified and sealed.',
    actionTaken: 'VERIFY_AST',
    evidence: 'Valid typed nodes: 11',
    confidence: 1,
    resultStatus: 'VERIFIED',
    timestamp: '2026-12-08 17:11:22.545',
  },
  {
    agentId: 'AGENT-03-SEMANTIC',
    stage: 'DECIDE',
    observation: 'Constraint satisfiability verified.',
    decision: 'Approve verified constraints.',
    actionTaken: 'APPROVE_CONSTRAINTS',
    evidence: 'All bounds satisfied: [minLen=12, maxLen=32]',
    confidence: 1,
    resultStatus: 'PASS',
    timestamp: '2026-12-08 17:11:22.546',
  },
  {
    agentId: 'AGENT-04-POLICY-IR',
    stage: 'DECIDE',
    observation: 'Synthesized Hopcroft Minimized DFA.',
    decision: 'Execute IR dead-rule elimination and formal automata synthesis passes across policy AST.',
    actionTaken: 'EXECUTE_IR_OPTIMIZATION',
    evidence:
      'Nodes reduced from 11 to 11 | DFA Automata: NFA=580, Raw DFA=389, Min DFA=388 (0% reduction) with semantic equivalence verified.',
    confidence: 1,
    resultStatus: 'OPTIMIZE',
    timestamp: '2026-12-08 17:11:22.619',
  },
  {
    agentId: 'AGENT-05-BREACH-FILTER-SYNTHESIZER',
    stage: 'SYNTHESIZE',
    observation: 'Synthesized Bloom filter.',
    decision: 'Embed static bit array.',
    actionTaken: 'EMIT_STATIC_BLOOM_RODATA',
    evidence: 'Theoretical expected FPR = 0.001000, Exact verification entries = 3000',
    confidence: 1,
    resultStatus: 'FILTER_SYNTHESIZED',
    timestamp: '2026-12-08 17:11:22.705',
  },
  {
    agentId: 'AGENT-06-VALIDATION',
    stage: 'VERIFY',
    observation: 'Comparing expected test oracle results.',
    decision: 'Test failures detected.',
    actionTaken: 'VERIFY_RUNTIME_ORACLE',
    evidence: 'Line 10: 25 total assertions executed.',
    confidence: 0,
    resultStatus: 'FAILED',
    timestamp: '2026-12-08 17:11:22.861',
  },
];

const SAMPLE_RUN: PipelineRunSummaryItem = {
  runId: '11111111-1111-4111-8111-111111111111',
  policyName: 'Enterprise DSL 2.0',
  ok: false,
  blockedAt: 'test',
  hitlRequired: false,
  durationsMs: {
    guard: 7,
    lex: 1,
    parse: 1,
    semantic: 1,
    ir: 81,
    codegen: 81,
    audit: 75,
    test: 77,
    total: 324,
  },
  createdAt: '2026-12-08T17:11:22.000Z',
};

describe('Logs Design Kit & Redesigned Telemetry Tab (SSR)', () => {
  after(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('renders StatusBadge variants with semantic tone classes and dot', () => {
    const cases: Array<[string, string]> = [
      ['ACCEPT', 'logs-badge-success'],
      ['PASS', 'logs-badge-success'],
      ['REJECT', 'logs-badge-danger'],
      ['FAIL', 'logs-badge-danger'],
      ['NEEDS_HUMAN', 'logs-badge-warning'],
      ['OBSERVED', 'logs-badge-info'],
      ['SKIPPED', 'logs-badge-neutral'],
    ];

    for (const [status, expectedClass] of cases) {
      const html = renderToStaticMarkup(React.createElement(StatusBadge, { status }));
      assert(html.includes(expectedClass), `Expected ${expectedClass} for ${status}`);
      assert(html.includes('logs-badge-dot'));
      assert(html.includes(status));
    }
  });

  it('renders SectionCard, KpiTile, EmptyState, ErrorState, LoadingSkeleton, and RawJsonDrawer', () => {
    const cardHtml = renderToStaticMarkup(
      React.createElement(
        SectionCard,
        {
          title: 'Stage Summary',
          subtitle: 'Read-only metrics',
          actions: React.createElement('button', { type: 'button' }, 'Export'),
        },
        React.createElement('p', null, 'Card body'),
      ),
    );
    assert(cardHtml.includes('Stage Summary'));
    assert(cardHtml.includes('Read-only metrics'));
    assert(cardHtml.includes('Export'));
    assert(cardHtml.includes('Card body'));

    const kpiHtml = renderToStaticMarkup(
      React.createElement(KpiTile, {
        label: 'Total Pipeline Time',
        value: '324 ms',
        status: 'PASS',
        hint: '8 timed stages',
        accent: 'info',
      }),
    );
    assert(kpiHtml.includes('Total Pipeline Time'));
    assert(kpiHtml.includes('324 ms'));
    assert(kpiHtml.includes('logs-badge-success'));
    assert(kpiHtml.includes('8 timed stages'));

    const emptyHtml = renderToStaticMarkup(
      React.createElement(EmptyState, {
        title: 'Nothing selected',
        description: 'Pick a run to inspect.',
      }),
    );
    assert(emptyHtml.includes('Nothing selected'));
    assert(emptyHtml.includes('Pick a run to inspect.'));

    const errorHtml = renderToStaticMarkup(
      React.createElement(ErrorState, {
        title: 'Load failed:',
        message: 'Timeout reached',
        onRetry: () => {},
      }),
    );
    assert(errorHtml.includes('role="alert"'));
    assert(errorHtml.includes('Load failed:'));
    assert(errorHtml.includes('Timeout reached'));
    assert(errorHtml.includes('Retry'));

    const skelHtml = renderToStaticMarkup(
      React.createElement(LoadingSkeleton, { label: 'Loading stage data…', rows: 3 }),
    );
    assert(skelHtml.includes('aria-busy="true"'));
    assert(skelHtml.includes('Loading stage data…'));

    const collapsedDrawerHtml = renderToStaticMarkup(
      React.createElement(RawJsonDrawer, { data: { ok: true } }),
    );
    assert(collapsedDrawerHtml.includes('View raw JSON'));
    assert(collapsedDrawerHtml.includes('Copy JSON'));
    assert(collapsedDrawerHtml.includes('aria-expanded="false"'));
    assert(collapsedDrawerHtml.includes('hidden=""'));

    const openDrawerHtml = renderToStaticMarkup(
      React.createElement(RawJsonDrawer, { data: { agentId: 'AGENT-00' }, defaultOpen: true }),
    );
    assert(openDrawerHtml.includes('aria-expanded="true"'));
    assert(openDrawerHtml.includes('AGENT-00'));
  });

  it('renders TelemetrySubPanel with 4 KPI tiles, Agent 0..7 SVG timeline, diagnostics table, and RawJsonDrawer', () => {
    const html = renderToStaticMarkup(
      React.createElement(TelemetrySubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        selectedRun: SAMPLE_RUN,
        telemetryState: {
          status: 'ready',
          data: REAL_TELEMETRY_SAMPLE,
          message: null,
          code: null,
        },
        onRetry: () => {},
      }),
    );

    // 4 KPI tiles using real fields
    assert(html.includes('Overall Result'));
    assert(html.includes('Total Pipeline Time'));
    assert(html.includes('324 ms'));
    assert(html.includes('Agents Run'));
    assert(html.includes('7 / 8'));
    assert(html.includes('Issues / Flags'));

    // Horizontal timeline for Agents 0..7 with SVG bar and SKIPPED for Agent 7
    for (let i = 0; i <= 7; i += 1) {
      assert(html.includes(`Agent ${i}`), `Missing timeline step Agent ${i}`);
    }
    assert(html.includes('AGENT-00-INPUT-GUARD'));
    assert(html.includes('AGENT-07-SECURITY-AUDIT'));
    assert(html.includes('SKIPPED'));
    assert(html.includes('<svg'));
    assert(html.includes('Not provided by engine'));

    // Diagnostics table with all 6 columns, filter chips, search, Show more, and RawJsonDrawer
    for (const col of ['Agent', 'Phase', 'Decision', 'Action', 'Evidence', 'Status']) {
      assert(html.includes(`scope="col">${col}</th>`), `Missing column ${col}`);
    }
    assert(html.includes('All (7)'));
    assert(html.includes('Issues only (1)'));
    assert(html.includes('Show more'));
    assert(html.includes('Line 10'));
    assert(html.includes('View raw JSON'));
  });

  it('renders "Not provided by engine" when run summary durations are absent', () => {
    const html = renderToStaticMarkup(
      React.createElement(TelemetrySubPanel, {
        selectedRunId: '22222222-2222-4222-8222-222222222222',
        selectedRun: null,
        telemetryState: {
          status: 'ready',
          data: [REAL_TELEMETRY_SAMPLE[0]!],
          message: null,
          code: null,
        },
        onRetry: () => {},
      }),
    );

    assert(html.includes('Total Pipeline Time'));
    assert(html.includes('Not provided by engine'));
    assert(html.includes('1 / 8'));
    assert(html.includes('Issues only (0)'));
  });

  it('renders TokensSubPanel summary strip, pastel token stream, legend, collapsed Details table, and RawJsonDrawer', () => {
    const html = renderToStaticMarkup(
      React.createElement(TokensSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        state: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            count: 6,
            ok: true,
            decision: 'PROCEED',
            items: [
              { type: 'Identifier', lexeme: 'minLength', line: 1, col: 1 },
              { type: 'Number', lexeme: '12', line: 1, col: 11 },
              { type: 'Newline', lexeme: '\\n', line: 1, col: 13 },
              { type: 'Identifier', lexeme: 'blacklist', line: 2, col: 1 },
              { type: 'String', lexeme: 'password', line: 2, col: 11 },
              { type: 'End', lexeme: '', line: 2, col: 21 },
            ],
          },
        },
        onRetry: () => {},
      }),
    );

    assert(html.includes('Total tokens:'));
    assert(html.includes('Identifier: 2'));
    assert(html.includes('Number: 1'));
    assert(html.includes('String: 1'));
    assert(html.includes('Newline: 1'));
    assert(html.includes('End: 1'));
    assert(html.includes('Hide Newline tokens'));
    assert(html.includes('logs-token-type-identifier'));
    assert(html.includes('logs-token-type-number'));
    assert(html.includes('logs-token-type-string'));
    assert(html.includes('data-tooltip="Identifier · Line 1:1"'));
    assert(html.includes('Legend'));
    assert(html.includes('Details (6)'));
    assert(html.includes('aria-expanded="false"'));
    assert(html.includes('Line:Col'));
    assert(html.includes('View raw JSON'));
  });

  it('caps TokensSubPanel stream at 200 tokens with Show all button and renders empty/error states', () => {
    const manyTokens = Array.from({ length: 205 }, (_, i) => ({
      type: 'Identifier',
      lexeme: `tok_${i}`,
      line: i + 1,
      col: 1,
    }));

    const largeHtml = renderToStaticMarkup(
      React.createElement(TokensSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        state: {
          status: 'ready',
          message: null,
          code: null,
          data: { count: 205, ok: true, decision: 'PROCEED', items: manyTokens },
        },
        onRetry: () => {},
      }),
    );
    assert(largeHtml.includes('Show all (205)'));
    const streamSlice = largeHtml.slice(
      largeHtml.indexOf('logs-token-stream'),
      largeHtml.indexOf('logs-token-legend'),
    );
    assert(streamSlice.includes('tok_199'));
    assert(!streamSlice.includes('tok_204'));

    const emptyHtml = renderToStaticMarkup(
      React.createElement(TokensSubPanel, {
        selectedRunId: null,
        state: { status: 'idle', data: null, message: null, code: null },
        onRetry: () => {},
      }),
    );
    assert(emptyHtml.includes('No pipeline run selected'));

    const errHtml = renderToStaticMarkup(
      React.createElement(TokensSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        state: { status: 'error', data: null, message: 'Stage read failed.', code: 'ERR' },
        onRetry: () => {},
      }),
    );
    assert(errHtml.includes('Unable to load Tokens:'));
    assert(errHtml.includes('Stage read failed.'));
    assert(errHtml.includes('Retry'));
  });

  it('computes non-overlapping tidy AST tree layout, auto-collapse, 300-node cap, and IR groups', () => {
    const sampleAst = {
      nodeCount: 5,
      nodes: [
        { line: 1, col: 1, repr: 'LengthConstraint[min: 12]', nodeType: 'LengthConstraint', boundType: 'min', length: 12 },
        { line: 2, col: 1, repr: 'CharacterConstraint[uppercase >= 1]', nodeType: 'CharacterConstraint', charClass: 'uppercase', minCount: 1 },
        { line: 3, col: 1, repr: 'PatternConstraint[forbid spaces]', nodeType: 'PatternConstraint', patternType: 'spaces', threshold: 1 },
        { line: 4, col: 1, repr: 'DictionaryConstraint[blacklist: "password"]', nodeType: 'DictionaryConstraint', blacklistedWord: 'password' },
        { line: 5, col: 1, repr: 'StrengthConstraint[minLevel: strong]', nodeType: 'StrengthConstraint', minimumLevel: 'strong' },
      ],
    };
    const root = buildAstTree(sampleAst);
    const layout = layoutTidyTree(root, new Set());
    assert.equal(layout.nodes.length, 14);
    assert.equal(layout.edges.length, 13);
    assert.equal(layout.truncatedCount, 0);

    // Ensure no two nodes at the same depth overlap horizontally
    const byDepth = new Map<number, Array<{ x: number; width: number }>>();
    for (const box of layout.nodes) {
      const list = byDepth.get(box.node.depth) ?? [];
      list.push({ x: box.x, width: box.width });
      byDepth.set(box.node.depth, list);
    }
    for (const boxes of byDepth.values()) {
      boxes.sort((a, b) => a.x - b.x);
      for (let i = 1; i < boxes.length; i += 1) {
        assert(boxes[i]!.x >= boxes[i - 1]!.x + boxes[i - 1]!.width, 'AST nodes overlapped horizontally');
      }
    }

    // Large tree auto-collapses deeper levels and enforces 300-node render cap
    const largeAst = {
      nodeCount: 220,
      nodes: Array.from({ length: 220 }, (_, i) => ({
        line: i + 1,
        col: 1,
        repr: `DictionaryConstraint[blacklist: "word${i}"]`,
        nodeType: 'DictionaryConstraint',
        blacklistedWord: `word${i}`,
      })),
    };
    const largeRoot = buildAstTree(largeAst);
    const defaultCollapsed = getDefaultCollapsedIds(largeRoot);
    assert(defaultCollapsed.size > 0);
    const capped = layoutTidyTree(largeRoot, new Set(), MAX_RENDERED_AST_NODES);
    assert.equal(capped.visibleNodeCount, MAX_RENDERED_AST_NODES);
    assert(capped.truncatedCount > 0);

    const groups = buildIrGroups({
      originalNodeCount: 12,
      optimizedNodeCount: 12,
      semanticEquivalence: true,
      length: { minLength: 12, maxLength: 32 },
      charClass: { minUpper: 1, minLower: 1, minDigit: 2, minSpecial: 1 },
      pattern: { forbidSpaces: true, sequenceLimit: 3, repetitionLimit: 3 },
      security: { strengthRequirement: 'strong', blacklist: ['password', 'admin'] },
    });
    assert.equal(groups.length, 4);
    assert.equal(groups[0]!.title, 'Length Bounds');
    assert.equal(groups[3]!.rules.length, 3);
  });

  it('renders merged AstIrSubPanel side-by-side with SVG graph, controls, node details, IR groups, and Raw IR JSON', () => {
    const html = renderToStaticMarkup(
      React.createElement(AstIrSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        astState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            nodeCount: 3,
            ok: true,
            decision: 'PROCEED',
            nodes: [
              { line: 1, col: 1, repr: 'LengthConstraint[min: 12]', nodeType: 'LengthConstraint', boundType: 'min', length: 12 },
              { line: 2, col: 1, repr: 'CharacterConstraint[digit >= 2]', nodeType: 'CharacterConstraint', charClass: 'digit', minCount: 2 },
              { line: 3, col: 1, repr: 'StrengthConstraint[minLevel: strong]', nodeType: 'StrengthConstraint', minimumLevel: 'strong' },
            ],
          },
        },
        irState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            originalNodeCount: 3,
            optimizedNodeCount: 3,
            semanticEquivalence: true,
            length: { minLength: 12, maxLength: -1 },
            charClass: { minUpper: 0, minLower: 0, minDigit: 2, minSpecial: 0 },
            pattern: { forbidSpaces: false, sequenceLimit: -1, repetitionLimit: -1 },
            security: { strengthRequirement: 'strong', blacklist: [] },
            ok: true,
            decision: 'PROCEED',
          },
        },
        onRetryAst: () => {},
        onRetryIr: () => {},
        onOpenAutomata: () => {},
      }),
    );

    assert(html.includes('Syntax tree'));
    assert(html.includes('Intermediate representation'));
    assert(html.includes('Graph'));
    assert(html.includes('Outline'));
    assert(html.includes('Export SVG'));
    assert(html.includes('Export PNG'));
    assert(html.includes('Copy JSON'));
    assert(html.includes('Node details'));
    assert(html.includes('Legend'));
    assert(html.includes('Length Bounds'));
    assert(html.includes('Character Classes'));
    assert(html.includes('Pattern Restrictions'));
    assert(html.includes('Security &amp; Blocklist'));
    assert(html.includes('Raw IR JSON'));
  });

  it('groups real DFA symbol classes, lays out self-loops, and caps big DFAs to 40 states in focus mode', () => {
    const lowerCodes = Array.from({ length: 26 }, (_, i) => 97 + i);
    const digitCodes = Array.from({ length: 10 }, (_, i) => 48 + i);
    assert.equal(formatSymbolClassLabel(lowerCodes), 'a-z');
    assert.equal(formatSymbolClassLabel([...lowerCodes, ...digitCodes]), 'a-z, 0-9');
    assert.equal(formatSymbolClassLabel([65, 66]), 'A, B');

    const smallDfaPayload = {
      metrics: { nfaStateCount: 12, rawDfaStateCount: 4, minDfaStateCount: 3, compressionRatio: 0.25 },
      dfa: {
        startState: 0,
        stateCount: 3,
        acceptingStates: [0, 1],
        rejectStates: [2],
        states: [
          { id: 0, isAccepting: true, isRejectState: false, defaultTransition: 0, transitions: lowerCodes.map((c) => [c, 1] as const) },
          { id: 1, isAccepting: true, isRejectState: false, defaultTransition: 1, transitions: [[32, 2]] },
          { id: 2, isAccepting: false, isRejectState: true, defaultTransition: 2, transitions: [] },
        ],
      },
    };
    const summary = summarizeDfaMetrics(smallDfaPayload);
    assert.equal(summary.dfaStates, 3);
    assert.equal(summary.explicitTransitionsCount, 27);
    assert.equal(summary.alphabetSize, 27);
    assert.equal(summary.acceptingStatesCount, 2);
    assert.equal(summary.nfaStateCount, 12);

    const smallLayout = layoutDfaDiagram(smallDfaPayload.dfa);
    assert.equal(smallLayout.isFocusMode, false);
    assert.equal(smallLayout.visibleStateCount, 3);
    assert(smallLayout.edges.some((e) => e.symbolClass === 'a-z'));
    assert(smallLayout.edges.some((e) => e.isSelfLoop));

    const rows = buildTransitionTableRows(smallDfaPayload.dfa.states);
    assert(rows.some((r) => r.stateId === 0 && r.symbolClass === 'a-z' && r.nextStateId === 1));

    // Big DFA (> 40 states) triggers focus mode capped at MAX_VISIBLE_DFA_STATES (40)
    const bigStates = Array.from({ length: 65 }, (_, id) => ({
      id,
      isAccepting: id < 64,
      isRejectState: id === 64,
      defaultTransition: 0,
      transitions: id === 0 ? Array.from({ length: 50 }, (__, k) => [33 + k, k + 1] as const) : [[65, Math.min(64, id + 1)]],
    }));
    const bigLayout = layoutDfaDiagram(
      {
        startState: 0,
        stateCount: 65,
        acceptingStates: bigStates.slice(0, 64).map((s) => s.id),
        rejectStates: [64],
        states: bigStates,
      },
      0,
      MAX_VISIBLE_DFA_STATES,
    );
    assert.equal(bigLayout.isFocusMode, true);
    assert.equal(bigLayout.totalStates, 65);
    assert.equal(bigLayout.visibleStateCount, 40);
  });

  it('renders AutomataSubPanel KPIs, SVG DFA diagram, big-DFA focus note, transition table, RawJsonDrawer, and empty state', () => {
    const bigStates = Array.from({ length: 45 }, (_, id) => ({
      id,
      isAccepting: id !== 44,
      isRejectState: id === 44,
      defaultTransition: 0,
      transitions:
        id === 0
          ? Array.from({ length: 44 }, (__, k) => [33 + k, k + 1] as const)
          : [[65, (id + 1) % 45]],
    }));

    const html = renderToStaticMarkup(
      React.createElement(AutomataSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        automataRef: {
          available: true,
          fetchUrl: `/compiler/api/pipeline/runs/${SAMPLE_RUN.runId}/stages/automata`,
          metrics: { nfaStateCount: 90, rawDfaStateCount: 48, minDfaStateCount: 45, compressionRatio: 0.5 },
        },
        state: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            metrics: { nfaStateCount: 90, rawDfaStateCount: 48, minDfaStateCount: 45, compressionRatio: 0.5 },
            dfa: {
              startState: 0,
              stateCount: 45,
              rawDfaStateCount: 48,
              acceptingStates: bigStates.slice(0, 44).map((s) => s.id),
              rejectStates: [44],
              states: bigStates,
            },
          },
        },
        onRetry: () => {},
      }),
    );

    assert(html.includes('DFA States'));
    assert(html.includes('Transitions'));
    assert(html.includes('Alphabet Size'));
    assert(html.includes('Accepting States'));
    assert(html.includes('NFA States'));
    assert(html.includes('DFA State Diagram'));
    assert(html.includes('Showing 40 of 45 states'));
    assert(html.includes('Focus state'));
    assert(html.includes('Export SVG'));
    assert(html.includes('Transition table'));
    assert(html.includes('Symbol class'));
    assert(html.includes('View raw JSON'));

    const missingHtml = renderToStaticMarkup(
      React.createElement(AutomataSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        automataRef: null,
        state: { status: 'ready', message: null, code: null, data: {} },
        onRetry: () => {},
      }),
    );
    assert(missingHtml.includes('Not provided by engine'));
  });

  it('tokenizes C++17 and JSON lines without dependencies and formats byte sizes', () => {
    assert.equal(formatCodeByteSize(null), 'Not provided by engine');
    assert.equal(formatCodeByteSize(512), '512 B');
    assert.equal(formatCodeByteSize(2048), '2.0 KB');

    const cppLines = [
      '#include <string>',
      '/* block start',
      '   still comment */',
      'static const int kMin = 12; // length',
      'return "ok\\"";',
    ];
    const cppTokens = tokenizeCodeLines(cppLines, 'cpp');
    assert.equal(cppTokens[0]![0]!.kind, 'preprocessor');
    assert.equal(cppTokens[1]![0]!.kind, 'comment');
    assert.equal(cppTokens[2]![0]!.kind, 'comment');
    assert(cppTokens[3]!.some((t) => t.kind === 'keyword' && t.text === 'const'));
    assert(cppTokens[3]!.some((t) => t.kind === 'number' && t.text === '12'));
    assert(cppTokens[3]!.some((t) => t.kind === 'comment' && t.text === '// length'));
    assert(cppTokens[4]!.some((t) => t.kind === 'string' && t.text === '"ok\\""'));

    const jsonTokens = tokenizeCodeLines(['{"ok": true, "m_bits": 43133}'], 'json');
    assert(jsonTokens[0]!.some((t) => t.kind === 'string' && t.text === '"ok"'));
    assert(jsonTokens[0]!.some((t) => t.kind === 'keyword' && t.text === 'true'));
    assert(jsonTokens[0]!.some((t) => t.kind === 'number' && t.text === '43133'));
  });

  it('renders GeneratedCodeSubPanel KPIs, file selector, light syntax viewer, wrap toggle, line cap, and empty/error states', () => {
    const sampleCode = [
      '// Hardened validator',
      '#include <string>',
      'bool validate(const std::string& pw) { return pw.size() >= 12; }',
    ].join('\n');

    const html = renderToStaticMarkup(
      React.createElement(GeneratedCodeSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            artifactId: '33333333-3333-4333-8333-333333333333',
            cppSizeBytes: 2048,
            sha256Hex: 'abcdef1234567890fedcba',
            bloomManifest: { generator: 'AGENT-05', bloom_filter: { m_bits: 43133 } },
            ok: true,
            decision: 'PROCEED',
          },
        },
        codeState: {
          status: 'ready',
          message: null,
          code: null,
          data: { code: sampleCode, sha256Hex: 'abcdef1234567890fedcba' },
        },
        onRetryValidator: () => {},
        onLoadCode: () => {},
        onDownloadArtifact: () => {},
        exportBusy: false,
      }),
    );

    assert(html.includes('Generated Files'));
    assert(html.includes('Total Size'));
    assert(html.includes('Codegen Decision'));
    assert(html.includes('SHA-256 Digest'));
    assert(html.includes('validator.cpp (C++17)'));
    assert(html.includes('generated_bloom_manifest.json (JSON)'));
    assert(html.includes('Wrap lines'));
    assert(html.includes('Copy code'));
    assert(html.includes('Download C++ validator'));
    assert(html.includes('logs-tok-comment'));
    assert(html.includes('logs-tok-keyword'));
    assert(html.includes('logs-tok-number'));

    // Large file > 400 lines shows cap button
    const bigCode = Array.from({ length: 450 }, (_, i) => `int x_${i} = ${i};`).join('\n');
    const bigHtml = renderToStaticMarkup(
      React.createElement(GeneratedCodeSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: { artifactId: '33333333-3333-4333-8333-333333333333', ok: true },
        },
        codeState: {
          status: 'ready',
          message: null,
          code: null,
          data: { code: bigCode, sha256Hex: null },
        },
        onRetryValidator: () => {},
        onLoadCode: () => {},
        onDownloadArtifact: () => {},
        exportBusy: false,
      }),
    );
    assert(bigHtml.includes('Show all (450 lines)'));
    assert(bigHtml.includes('x_399'));
    assert(!bigHtml.includes('x_449'));

    const missingHtml = renderToStaticMarkup(
      React.createElement(GeneratedCodeSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        validatorState: { status: 'unavailable', message: null, code: null, data: null },
        codeState: { status: 'idle', message: null, code: null, data: null },
        onRetryValidator: () => {},
        onLoadCode: () => {},
        onDownloadArtifact: () => {},
        exportBusy: false,
      }),
    );
    assert(missingHtml.includes('Not provided by engine'));

    const errHtml = renderToStaticMarkup(
      React.createElement(GeneratedCodeSubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        validatorState: { status: 'error', message: 'Network failed.', code: 'ERR', data: null },
        codeState: { status: 'idle', message: null, code: null, data: null },
        onRetryValidator: () => {},
        onLoadCode: () => {},
        onDownloadArtifact: () => {},
        exportBusy: false,
      }),
    );
    assert(errHtml.includes('Unable to load Generated Code:'));
    assert(errHtml.includes('Retry'));
  });

  it('maps real guard, audit, and evaluate payloads without inventing scores', () => {
    const cleanSummary = buildSecuritySummary({
      guard: { isAttack: false, categoryName: 'BENIGN_SAFE', riskLevel: 'SAFE', ok: true, decision: 'PASS' },
      audit: {
        gate2_passed: true,
        decision: 'APPROVE',
        checklist: [{ name: 'Input bounded', passed: true, detail: '4096-byte limit' }],
      },
      evaluate: null,
    });
    assert.equal(cleanSummary.verdictTone, 'success');
    assert.equal(cleanSummary.verdictStatus, 'APPROVE');
    assert.equal(cleanSummary.detectionsCount, 0);
    assert.equal(cleanSummary.highestRiskLabel, 'SAFE');
    assert.equal(cleanSummary.findings.length, 0);
    assert.equal(cleanSummary.findingsByCategory.length, 0);

    const attackSummary = buildSecuritySummary({
      guard: {
        isAttack: true,
        categoryName: 'PROMPT_INJECTION',
        riskLevel: 'CRITICAL',
        attackPatternDetected: 'ignore previous instructions',
        explanation: 'Prompt override attempted.',
        ok: false,
        decision: 'BLOCK',
      },
      audit: {
        gate2_passed: false,
        decision: 'REJECT',
        checklist: [{ name: 'No hardcoded secrets', passed: false, detail: 'Secret literal found' }],
      },
      evaluate: {
        runId: 'r1',
        policyName: 'P',
        verdict: 'REJECT',
        accepted: false,
        criticalFindings: ['Compromised password'],
      },
    });
    assert.equal(attackSummary.verdictTone, 'danger');
    assert.equal(attackSummary.detectionsCount, 3);
    assert.equal(attackSummary.highestRiskLabel, 'CRITICAL');
    assert.equal(attackSummary.findingsByCategory.length, 3);

    const partialSummary = buildSecuritySummary({
      guard: { isAttack: false, categoryName: 'BENIGN_SAFE', riskLevel: 'SAFE', ok: true, decision: 'PASS' },
      audit: null,
      evaluate: null,
    });
    assert.equal(partialSummary.verdictTone, 'warning');
  });

  it('renders SecuritySubPanel verdict banner, KPIs, Findings by category SVG chart, filter chips, Show more, EmptyState, and RawJsonDrawer', () => {
    const cleanHtml = renderToStaticMarkup(
      React.createElement(SecuritySubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        guardState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            isAttack: false,
            categoryName: 'BENIGN_SAFE',
            riskLevel: 'SAFE',
            mitigationAction: 'ALLOW_COMPILATION',
            ok: true,
            decision: 'PASS',
          },
        },
        auditState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            gate2_passed: true,
            decision: 'APPROVE',
            checklist: [{ name: 'Input bounded', passed: true, detail: '4096-byte limit enforced' }],
          },
        },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(cleanHtml.includes('Dual Security Gates Approved'));
    assert(cleanHtml.includes('logs-verdict-success'));
    assert(cleanHtml.includes('No findings'));
    assert(!cleanHtml.includes('Findings by category'));
    assert(cleanHtml.includes('View raw JSON'));

    const longDetail = 'Detected adversarial directive attempting to bypass length checks and disable security enforcement across compiled output.';
    const attackHtml = renderToStaticMarkup(
      React.createElement(SecuritySubPanel, {
        selectedRunId: SAMPLE_RUN.runId,
        guardState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            isAttack: true,
            categoryName: 'SECURITY_DOWNGRADE',
            riskLevel: 'CRITICAL',
            attackPatternDetected: longDetail,
            mitigationAction: 'BLOCK_COMPILATION',
            ok: false,
            decision: 'BLOCK',
          },
        },
        auditState: {
          status: 'unavailable',
          message: 'Halted at guard.',
          code: 'STAGE_NOT_FOUND',
          data: null,
        },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(attackHtml.includes('logs-verdict-danger'));
    assert(attackHtml.includes('Findings by category'));
    assert(attackHtml.includes('CRITICAL (1)'));
    assert(attackHtml.includes('Show more'));
    assert(attackHtml.includes('SECURITY_DOWNGRADE'));
    assert(attackHtml.includes('Source stage'));
  });
});

describe('BlocklistBloomSubPanel SSR (Step E8)', () => {
  it('renders empty state when no run is selected', () => {
    const html = renderToStaticMarkup(
      React.createElement(BlocklistBloomSubPanel, {
        selectedRunId: null,
        validatorState: { status: 'idle', message: null, code: null, data: null },
        constraintsState: { status: 'idle', message: null, code: null, data: null },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(html.includes('No pipeline run selected'));
  });

  it('caps blocklist chips at 100, skips probe SVG when evaluate is absent, and renders real KPIs', () => {
    const words = Array.from({ length: 120 }, (_, i) => `word-${String(i).padStart(3, '0')}`);
    const html = renderToStaticMarkup(
      React.createElement(BlocklistBloomSubPanel, {
        selectedRunId: 'run-e8-1',
        constraintsState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            blacklist: words,
            minStrength: 'strong',
          },
        },
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            artifactId: 'art-e8',
            bloomManifest: {
              synthesis_status: 'SUCCESS',
              bloom_filter: {
                m_bits: 43133,
                m_bytes: 5392,
                k_hash_functions: 10,
                target_false_positive_probability: 0.001,
                theoretical_expected_false_positive_probability: 0.000999987,
                hashing_algorithm: 'FNV1A_DOUBLE_HASH',
              },
              exact_verification: {
                exact_keys_count: 3000,
                total_embedded_bytes: 53768,
              },
              corpus_summary: {
                status_message: '3000 canonical entries compiled',
              },
              leetspeak_analysis: {
                matching_rule: 'Single-pass substitution map',
              },
              provenance: [
                {
                  source_id: 'data/breach_corpus.txt',
                  source_type: 'LOCAL_TEXT',
                  valid_entry_count: 3000,
                  status_message: 'Loaded',
                },
              ],
            },
          },
        },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(html.includes('DSL blocklist words'));
    assert(html.includes('120'));
    assert(html.includes('43,133 bits'));
    assert(html.includes('5,392 bytes'));
    assert(html.includes('Hash functions (k)'));
    assert(html.includes('0.001'));
    assert(html.includes('<code>word-000</code>'));
    assert(html.includes('<code>word-099</code>'));
    assert(!html.includes('<code>word-100</code>'));
    assert(html.includes('Showing 100 of 120 matching (120 total)'));
    assert(html.includes('Show all (120)'));
    assert(!html.includes('<svg'));
    assert(html.includes('How it works:'));
    assert(html.includes('View raw JSON'));
    assert(html.includes('data/breach_corpus.txt'));
    assert(html.includes('Not provided by engine: run a check in the Password Test tab'));
  });

  it('renders SVG probe-bit fill bar when live evaluate bloomCheck provides probe counts', () => {
    const html = renderToStaticMarkup(
      React.createElement(BlocklistBloomSubPanel, {
        selectedRunId: 'run-e8-2',
        constraintsState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            blacklist: ['password', 'admin'],
            minStrength: 'strong',
          },
        },
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            artifactId: 'art-e8',
            bloomManifest: {
              synthesis_status: 'SUCCESS',
              bloom_filter: {
                m_bits: 43133,
                m_bytes: 5392,
                k_hash_functions: 10,
                target_false_positive_probability: 0.001,
                theoretical_expected_false_positive_probability: 0.001,
              },
            },
          },
        },
        latestEvaluate: {
          runId: 'run-e8-2',
          policyName: 'Enterprise DSL 2.0',
          verdict: 'ACCEPT',
          accepted: true,
          bloomCheck: {
            status: 'DEFINITELY_NOT_PRESENT',
            inBloomFilter: false,
            inExactTable: false,
            probeCount: 10,
            setBitsCount: 6,
            probeIndices: [101, 202],
          },
          dictionary: {
            blocklistStatus: 'ACTIVE',
            matchCategory: 'Clean',
          },
        },
        onRetry: () => {},
      }),
    );
    assert(html.includes('<svg'));
    assert(html.includes('6 / 10 probed bits set (60%)'));
    assert(html.includes('101, 202'));
    assert(html.includes('DEFINITELY_NOT_PRESENT'));
  });

  it('shows Not provided by engine when manifest/constraints are missing and Retry on error', () => {
    const html = renderToStaticMarkup(
      React.createElement(BlocklistBloomSubPanel, {
        selectedRunId: 'run-e8-3',
        constraintsState: {
          status: 'error',
          message: 'Constraints load failed',
          code: 'HTTP_500',
          data: null,
        },
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: { artifactId: 'art-1', bloomManifest: null },
        },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(html.includes('Not provided by engine'));
    assert(html.includes('Constraints load failed'));
    assert(html.includes('Retry'));
    assert(html.includes('Not provided by engine: no Bloom manifest was attached to the validator artifact.'));
  });
});

describe('test-results-mapper unit tests (Step E9)', () => {
  it('masks quoted sample password literals in inputs and descriptions', () => {
    const masked = extractMaskedCaseInput({
      id: 'CUR-003',
      category: 'Length Bounds',
      description: "Eight characters below minLength 12 ('K9#mX2!q')",
      expectedOutcome: 'REJECT',
      actualVerdict: 'REJECT',
      matched: true,
      durationMs: 0.04,
    });
    assert(!masked.includes('K9#mX2!q'));
    assert(masked.includes('K9') && masked.includes('q (8)'));

    const maskedDesc = maskCaseDescription("Empty string ('')");
    assert(maskedDesc.includes('(empty string)'));

    assert.equal(
      extractMaskedCaseInput({
        id: 'MIN-1',
        category: 'Length',
        expectedOutcome: 'ACCEPT',
        actualVerdict: 'ACCEPT',
        matched: true,
        durationMs: 0.01,
      }),
      'Not provided by engine',
    );
  });

  it('aggregates donut percentages and per-category stacked counts from stress 71/100 data', () => {
    const chart = buildTestResultsChartData(
      {
        suite: 'stress',
        suiteLabel: 'stress / known gaps',
        totalCases: 100,
        matchedCount: 71,
        mismatchCount: 29,
        passRate: 71,
        acceptedCount: 25,
        rejectedCount: 75,
        durationMs: 65,
        cases: [
          {
            id: 'TC-PWD-001',
            category: 'Complexity',
            expectedOutcome: 'ACCEPT',
            actualVerdict: 'ACCEPT',
            matched: true,
            durationMs: 0.2,
          },
          {
            id: 'TC-PWD-033',
            category: 'Encoding',
            expectedOutcome: 'WARN',
            actualVerdict: 'REJECT',
            matched: false,
            durationMs: 0.1,
          },
          {
            id: 'TC-PWD-034',
            category: 'Encoding',
            expectedOutcome: 'ACCEPT',
            actualVerdict: 'ACCEPT',
            matched: true,
            durationMs: 0.1,
          },
        ],
      },
      'stress',
    );
    assert(chart !== null);
    assert.equal(chart.isStress, true);
    assert.equal(chart.honestSuiteLabel, 'Stress / known gaps');
    assert.equal(chart.passPct, 71);
    assert.equal(chart.failPct, 29);
    assert.equal(chart.categories.length, 2);
    assert.deepEqual(chart.categories[1], {
      category: 'Encoding',
      total: 2,
      passed: 1,
      failed: 1,
      passRate: 50,
    });
  });
});

describe('TestResultsSubPanel SSR (Step E9)', () => {
  it('renders empty state when no run is selected', () => {
    const html = renderToStaticMarkup(
      React.createElement(TestResultsSubPanel, {
        selectedRunId: null,
        selectedSuite: 'curated',
        running: false,
        runError: null,
        stageState: { status: 'idle', message: null, code: null, data: null },
        onSelectSuite: () => {},
        onRunSuite: () => {},
        onRetryStage: () => {},
      }),
    );
    assert(html.includes('No pipeline run selected'));
  });

  it('renders 72/72 curated KPIs, donut SVG, category bars, 25-row pagination, and masked inputs', () => {
    const cases = Array.from({ length: 72 }, (_, idx) => ({
      id: `CUR-${String(idx + 1).padStart(3, '0')}`,
      category: idx < 36 ? 'Length Bounds' : 'Require Digit',
      description: `Test vector ${idx + 1} ('K9#mX2!q')`,
      expectedOutcome: 'REJECT',
      actualVerdict: 'REJECT',
      matched: true,
      durationMs: 0.03,
      reasons: ['minLength violated'],
    }));
    const html = renderToStaticMarkup(
      React.createElement(TestResultsSubPanel, {
        selectedRunId: 'run-e9-1',
        selectedSuite: 'curated',
        running: false,
        runError: null,
        stageState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            suite: 'curated',
            suiteLabel: 'curated',
            totalCases: 72,
            matchedCount: 72,
            mismatchCount: 0,
            passRate: 100,
            acceptedCount: 29,
            rejectedCount: 43,
            durationMs: 42,
            cases,
          },
        },
        onSelectSuite: () => {},
        onRunSuite: () => {},
        onRetryStage: () => {},
      }),
    );
    assert(html.includes('id="test-suite-selector"'));
    assert(html.includes('72/72 (100%)'));
    assert(html.includes('Total cases'));
    assert(html.includes('Pass rate'));
    assert(html.includes('<svg'));
    assert(html.includes('Length Bounds'));
    assert(html.includes('Require Digit'));
    assert(html.includes('All (72)'));
    assert(html.includes('Failed only (0)'));
    assert(html.includes('Page 1 of 3'));
    assert(html.includes('CUR-001'));
    assert(html.includes('CUR-025'));
    assert(!html.includes('<code>CUR-026</code>'));
    assert(!html.includes("('K9#mX2!q')"));
    assert(html.includes('View raw JSON'));
  });

  it('keeps honest Stress / known gaps label with real 71/100 and error/empty states', () => {
    const stressHtml = renderToStaticMarkup(
      React.createElement(TestResultsSubPanel, {
        selectedRunId: 'run-e9-2',
        selectedSuite: 'stress',
        running: false,
        runError: null,
        stageState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            suite: 'stress',
            suiteLabel: 'stress / known gaps',
            totalCases: 100,
            matchedCount: 71,
            mismatchCount: 29,
            passRate: 71,
            acceptedCount: 25,
            rejectedCount: 75,
            durationMs: 65,
            cases: [
              {
                id: 'TC-PWD-033',
                category: 'Encoding',
                expectedOutcome: 'WARN',
                actualVerdict: 'REJECT',
                matched: false,
                durationMs: 0.05,
                reasons: ['Unsupported WARN tier'],
              },
            ],
          },
        },
        onSelectSuite: () => {},
        onRunSuite: () => {},
        onRetryStage: () => {},
      }),
    );
    assert(stressHtml.includes('Stress / known gaps'));
    assert(stressHtml.includes('71/100 (71%)'));
    assert(stressHtml.includes('Failed only (29)'));
    assert(stressHtml.includes('TC-PWD-033'));
    assert(stressHtml.includes('FAIL'));

    const errorHtml = renderToStaticMarkup(
      React.createElement(TestResultsSubPanel, {
        selectedRunId: 'run-e9-3',
        selectedSuite: 'curated',
        running: false,
        runError: 'Runner failed',
        stageState: {
          status: 'error',
          message: 'Stage load error',
          code: 'HTTP_500',
          data: null,
        },
        onSelectSuite: () => {},
        onRunSuite: () => {},
        onRetryStage: () => {},
      }),
    );
    assert(errorHtml.includes('Runner failed'));
    assert(errorHtml.includes('Stage load error'));
    assert(errorHtml.includes('Retry'));
  });
});
