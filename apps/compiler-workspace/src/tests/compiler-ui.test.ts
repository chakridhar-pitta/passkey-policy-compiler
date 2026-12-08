import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import {
  cancelBenchmarkJob,
  compilePipelinePolicy,
  computeBenchmarkPollDelayMs,
  DEFAULT_DSL2_SAMPLE,
  deleteBenchmarkJob,
  deletePipelineRun,
  evaluatePipelinePassword,
  executeAttackSimulation,
  executePipelineTestSuite,
  extractPipelineErrors,
  fetchArtifactSourceText,
  fetchAutomataFromReference,
  fetchBenchmarkJob,
  fetchBenchmarkJobResults,
  fetchPipelineRunDetail,
  fetchPipelineRunsList,
  fetchPipelineRunsPage,
  fetchPipelineRunStage,
  fetchPipelineRunTelemetry,
  listBenchmarkJobs,
  LOGS_SUB_TABS,
  parseLineColumnInfo,
  type PipelineCompileResponse,
  type PipelineTelemetryItem,
  resolveSafeAutomataFetchUrl,
  startBenchmarkJob,
  WORKSPACE_TABS,
} from '../lib/compiler/pipeline-client.ts';

const nextDir = path.resolve(process.cwd(), '.next');
fs.mkdirSync(nextDir, { recursive: true });
const tempTsxDir = fs.mkdtempSync(path.join(nextDir, 'compiler-ui-test-'));
const srcRoot = path.resolve(process.cwd(), 'src');

function transpileComponentModule(relFile: string): string {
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
    .replace(/(from\s+['"]file:\/\/[^'"]+\/lib\/[^'"]+)(['"])/g, '$1.ts$2')
    .replace(/(from\s+['"]file:\/\/[^'"]+\/db\/[^'"]+)(['"])/g, '$1.ts$2');

  const out = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2023,
      jsx: ts.JsxEmit.ReactJSX,
    },
  });
  const outPath = path.join(tempTsxDir, relFile.replace(/\.tsx?$/, '.mjs'));
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, out.outputText, 'utf8');
  return pathToFileURL(outPath).href;
}

transpileComponentModule(path.join('components', 'logs', 'ui', 'StatusBadge.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'SectionCard.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'KpiTile.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'EmptyState.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'ErrorState.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'LoadingSkeleton.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'RawJsonDrawer.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ui', 'index.ts'));
transpileComponentModule(path.join('components', 'logs', 'TelemetrySubPanel.tsx'));
transpileComponentModule(path.join('components', 'logs', 'TokensSubPanel.tsx'));
transpileComponentModule(path.join('components', 'logs', 'ast-tree-layout.ts'));
const astIrSubPanelUrl = transpileComponentModule(
  path.join('components', 'logs', 'AstIrSubPanel.tsx'),
);
transpileComponentModule(path.join('components', 'logs', 'dfa-layout.ts'));
transpileComponentModule(path.join('components', 'logs', 'AutomataSubPanel.tsx'));
transpileComponentModule(path.join('components', 'logs', 'code-tokenizer.ts'));
transpileComponentModule(path.join('components', 'logs', 'GeneratedCodeSubPanel.tsx'));
transpileComponentModule(path.join('components', 'logs', 'security-mapper.ts'));
transpileComponentModule(path.join('components', 'logs', 'SecuritySubPanel.tsx'));
transpileComponentModule(path.join('components', 'logs', 'BlocklistBloomSubPanel.tsx'));
transpileComponentModule(path.join('components', 'logs', 'test-results-mapper.ts'));
transpileComponentModule(path.join('components', 'logs', 'TestResultsSubPanel.tsx'));

const compilerTabUrl = transpileComponentModule(path.join('components', 'CompilerTabPanel.tsx'));
const passwordTestTabUrl = transpileComponentModule(
  path.join('components', 'PasswordTestTabPanel.tsx'),
);
const stageViewersUrl = transpileComponentModule(path.join('components', 'LogsStageViewers.tsx'));
const logsTabUrl = transpileComponentModule(path.join('components', 'LogsTabPanel.tsx'));
const benchmarkTabUrl = transpileComponentModule(path.join('components', 'BenchmarkTabPanel.tsx'));
const attackSimTabUrl = transpileComponentModule(
  path.join('components', 'AttackSimulatorTabPanel.tsx'),
);
const runHistoryUrl = transpileComponentModule(path.join('components', 'RunHistorySection.tsx'));
const workspaceViewUrl = transpileComponentModule(
  path.join('components', 'CompilerWorkspaceView.tsx'),
);

const { CompilerTabPanel } = (await import(compilerTabUrl)) as {
  CompilerTabPanel: React.ComponentType<Record<string, unknown>>;
};
const { PasswordTestTabPanel } = (await import(passwordTestTabUrl)) as {
  PasswordTestTabPanel: React.ComponentType<Record<string, unknown>>;
};
const {
  AstTreeSubPanel,
  AutomataSubPanel,
  BlocklistBloomSubPanel,
  GeneratedCodeSubPanel,
  IrSubPanel,
  SecuritySubPanel,
  TestResultsSubPanel,
  TokensSubPanel,
} = (await import(stageViewersUrl)) as {
  TokensSubPanel: React.ComponentType<Record<string, unknown>>;
  AstTreeSubPanel: React.ComponentType<Record<string, unknown>>;
  IrSubPanel: React.ComponentType<Record<string, unknown>>;
  AutomataSubPanel: React.ComponentType<Record<string, unknown>>;
  GeneratedCodeSubPanel: React.ComponentType<Record<string, unknown>>;
  SecuritySubPanel: React.ComponentType<Record<string, unknown>>;
  BlocklistBloomSubPanel: React.ComponentType<Record<string, unknown>>;
  TestResultsSubPanel: React.ComponentType<Record<string, unknown>>;
};
const { LogsTabPanel } = (await import(logsTabUrl)) as {
  LogsTabPanel: React.ComponentType<Record<string, unknown>>;
};
const { AstIrSubPanel } = (await import(astIrSubPanelUrl)) as {
  AstIrSubPanel: React.ComponentType<Record<string, unknown>>;
};
const { BenchmarkTabPanel, startBenchmarkBackoffPolling } = (await import(benchmarkTabUrl)) as {
  BenchmarkTabPanel: React.ComponentType<Record<string, unknown>>;
  startBenchmarkBackoffPolling: (opts: {
    pollFn: () => Promise<{ status: string; jobId: string } | null>;
    onUpdate: (job: { status: string; jobId: string }) => void;
    onTerminal?: (job: { status: string; jobId: string }) => void;
    initialDelayMs?: number;
    maxDelayMs?: number;
    setTimeoutFn?: typeof setTimeout;
    clearTimeoutFn?: typeof clearTimeout;
  }) => { stop: () => void };
};
const { AttackSimulatorTabPanel } = (await import(attackSimTabUrl)) as {
  AttackSimulatorTabPanel: React.ComponentType<Record<string, unknown>>;
};
const { RunHistorySection } = (await import(runHistoryUrl)) as {
  RunHistorySection: React.ComponentType<Record<string, unknown>>;
};
const { CompilerWorkspaceView } = (await import(workspaceViewUrl)) as {
  CompilerWorkspaceView: React.ComponentType<Record<string, unknown>>;
};

const IDLE_STATE = { status: 'idle', data: null, message: null, code: null };

const SAMPLE_SUCCESS_RESULT: PipelineCompileResponse = {
  runId: '11111111-1111-4111-8111-111111111111',
  ok: true,
  hitlRequired: false,
  policyId: '22222222-2222-4222-8222-222222222222',
  artifact: {
    id: '33333333-3333-4333-8333-333333333333',
    cppSizeBytes: 326676,
    sha256Hex: 'abcd1234',
  },
  stages: {
    guard: {
      isAttack: false,
      categoryName: 'BENIGN_SAFE',
      riskLevel: 'SAFE',
      ok: true,
      decision: 'PASS',
    },
    tokens: { count: 2, items: [{ type: 'Identifier', lexeme: 'minLength', line: 1, col: 1 }], ok: true, decision: 'PROCEED' },
    ast: { nodeCount: 1, nodes: [{ line: 1, col: 1, repr: 'LengthConstraint[min: 12]', nodeType: 'LengthConstraint', boundType: 'min', length: 12 }], ok: true, decision: 'PROCEED', hitlRequired: false },
    constraints: {
      minLength: 12,
      maxLength: 32,
      minUpper: 1,
      minLower: 1,
      minDigit: 2,
      minSpecial: 1,
      noSpaces: 1,
      maxSequence: 3,
      maxRepeated: 3,
      minStrength: 'strong',
      blacklist: ['password', 'admin'],
      ok: true,
      decision: 'APPROVE',
    },
    ir: { ok: true },
    validator: { ok: true },
    audit: { gate2_passed: true, ok: true, decision: 'APPROVE' },
    test: { conformance_rate: 100, tests_passed: 14, tests_total: 14, ok: true },
  },
  telemetry: [
    {
      agentId: 'AGENT-00-INPUT-GUARD',
      stage: 'OBSERVE',
      observation: 'Clean policy',
      decision: 'PASS',
      actionTaken: 'ALLOW',
      evidence: '0 threats',
      confidence: 1,
      resultStatus: 'PASS',
    },
  ],
  durationsMs: { total: 420 },
};

const SAMPLE_SEMANTIC_BLOCK_RESULT: PipelineCompileResponse = {
  runId: '44444444-4444-4444-8444-444444444444',
  ok: false,
  blockedAt: 'semantic',
  hitlRequired: false,
  stages: {
    guard: {
      isAttack: false,
      categoryName: 'BENIGN_SAFE',
      riskLevel: 'SAFE',
      ok: true,
      decision: 'PASS',
    },
    tokens: { count: 5, items: [], ok: true, decision: 'PROCEED' },
    ast: { nodeCount: 2, nodes: [], ok: true, decision: 'PROCEED', hitlRequired: false },
    constraints: {
      minLength: 12,
      maxLength: -1,
      minUpper: 0,
      minLower: 0,
      minDigit: 0,
      minSpecial: 0,
      noSpaces: -1,
      maxSequence: -1,
      maxRepeated: -1,
      minStrength: 'none',
      blacklist: [],
      ok: false,
      decision: 'REJECT',
    },
    ir: null,
    validator: null,
    audit: null,
    test: null,
  },
  telemetry: [
    {
      agentId: 'AGENT-03-SEMANTIC',
      stage: 'DECIDE',
      observation: 'Detected 1 semantic conflict(s).',
      decision: 'Halt pipeline: Policy is mathematically unsatisfiable or contradictory.',
      actionTaken: 'EMIT_SEMANTIC_BLOCK',
      evidence: 'Line 2: Lowercase requirement must be at least 1.',
      confidence: 0.99,
      resultStatus: 'BLOCK',
    },
  ],
  durationsMs: { total: 45 },
};

describe('Compiler Studio UI Components & Stage Viewers', () => {
  after(() => {
    fs.rmSync(tempTsxDir, { recursive: true, force: true });
  });

  it('defines all 5 top-level tabs and all 8 active Logs sub-tabs (merged AST & IR)', () => {
    assert.deepEqual(
      WORKSPACE_TABS.map((t) => ({ id: t.id, active: t.active })),
      [
        { id: 'compiler', active: true },
        { id: 'password-test', active: true },
        { id: 'logs', active: true },
        { id: 'benchmark', active: true },
        { id: 'attack-sim', active: true },
      ],
    );
    assert.equal(LOGS_SUB_TABS.length, 8);
    assert.equal(LOGS_SUB_TABS.filter((t) => t.active).length, 8);
    assert.equal(LOGS_SUB_TABS.filter((t) => !t.active).length, 0);
    assert(LOGS_SUB_TABS.some((t) => t.id === 'ast-ir' && t.label === 'AST & IR'));

    assert.match(DEFAULT_DSL2_SAMPLE, /minLength 12/);
    assert.match(DEFAULT_DSL2_SAMPLE, /require uppercase 1/);
    assert.match(DEFAULT_DSL2_SAMPLE, /forbid spaces/);
    assert.match(DEFAULT_DSL2_SAMPLE, /strength minimum strong/);
  });

  it('renders CompilerWorkspaceView shell with 5 tabs, default DSL 2.0 sample, and placeholder badges', () => {
    const html = renderToStaticMarkup(
      React.createElement(CompilerWorkspaceView, {
        initialPolicies: [],
        initialAuditEvents: [],
        recentPasskeyVerified: true,
      }),
    );

    assert(html.includes('Password Policy Compiler &amp; Private Validator Artifacts'));
    for (const tab of WORKSPACE_TABS) {
      assert(html.includes(`id="tab-${tab.id}"`), `Missing tab ${tab.id}`);
      assert(html.includes(tab.label), `Missing tab label ${tab.label}`);
    }
    assert(html.includes('minLength 12'));
    assert(html.includes('strength minimum strong'));
    assert(html.includes('Compile policy'));
  });

  it('renders CompilerTabPanel empty, loading, error, compiled, semantic-blocked, and HITL states', () => {
    const baseProps = {
      policyName: 'Enterprise DSL 2.0',
      dslSource: DEFAULT_DSL2_SAMPLE,
      compiling: false,
      requestError: null,
      result: null,
      exportBusy: false,
      onPolicyNameChange: () => {},
      onDslSourceChange: () => {},
      onResetSample: () => {},
      onCompile: () => {},
      onOpenTelemetry: () => {},
      onExportArtifact: () => {},
    };

    const emptyHtml = renderToStaticMarkup(React.createElement(CompilerTabPanel, baseProps));
    assert(emptyHtml.includes('No pipeline run executed in this session yet'));

    const loadingHtml = renderToStaticMarkup(
      React.createElement(CompilerTabPanel, { ...baseProps, compiling: true }),
    );
    assert(loadingHtml.includes('Compiling pipeline…'));
    assert(loadingHtml.includes('aria-busy="true"'));

    const reqErrorHtml = renderToStaticMarkup(
      React.createElement(CompilerTabPanel, {
        ...baseProps,
        requestError: 'Rate limit exceeded.',
      }),
    );
    assert(reqErrorHtml.includes('Compilation request failed:'));
    assert(reqErrorHtml.includes('Rate limit exceeded.'));

    const successHtml = renderToStaticMarkup(
      React.createElement(CompilerTabPanel, {
        ...baseProps,
        result: SAMPLE_SUCCESS_RESULT,
      }),
    );
    assert(successHtml.includes('COMPILED (All 8 stages passed)'));
    assert(successHtml.includes('BENIGN_SAFE'));
    assert(successHtml.includes('APPROVE'));
    assert(successHtml.includes('password, admin'));
    assert(successHtml.includes('Download C++ validator'));
    assert(successHtml.includes('No compiler errors detected.'));

    const blockedHtml = renderToStaticMarkup(
      React.createElement(CompilerTabPanel, {
        ...baseProps,
        result: SAMPLE_SEMANTIC_BLOCK_RESULT,
      }),
    );
    assert(blockedHtml.includes('BLOCKED at semantic'));
    assert(blockedHtml.includes('Line 2'));
    assert(blockedHtml.includes('Lowercase requirement must be at least 1.'));
    assert(blockedHtml.includes('AGENT-03-SEMANTIC'));

    const hitlHtml = renderToStaticMarkup(
      React.createElement(CompilerTabPanel, {
        ...baseProps,
        result: {
          ...SAMPLE_SEMANTIC_BLOCK_RESULT,
          blockedAt: 'parse',
          hitlRequired: true,
          stages: {
            ...SAMPLE_SEMANTIC_BLOCK_RESULT.stages,
            constraints: null,
            ast: {
              nodeCount: 0,
              nodes: [],
              hitlRequired: true,
              candidates: [
                { id: 'A', candidateText: 'require uppercase 1', rationale: 'Baseline', confidence: 0.5 },
                { id: 'B', candidateText: 'require uppercase 2', rationale: 'Strict', confidence: 0.5 },
              ],
            },
          },
          telemetry: [],
        },
      }),
    );
    assert(hitlHtml.includes('HITL REQUIRED at parse'));
    assert(hitlHtml.includes('Approve A: require uppercase 1'));
    assert(hitlHtml.includes('Approve B: require uppercase 2'));
  });

  it('renders LogsTabPanel 8 sub-tabs and Telemetry/Diagnostics states', () => {
    const baseLogsProps = {
      activeSubTab: 'telemetry-diagnostics',
      selectedRunId: null,
      recentRuns: [],
      runsLoading: false,
      telemetryState: IDLE_STATE,
      tokensState: IDLE_STATE,
      astState: IDLE_STATE,
      irState: IDLE_STATE,
      automataRef: null,
      automataState: IDLE_STATE,
      validatorState: IDLE_STATE,
      guardState: IDLE_STATE,
      auditState: IDLE_STATE,
      constraintsState: IDLE_STATE,
      latestEvaluate: null,
      testSuiteState: IDLE_STATE,
      selectedTestSuite: 'curated',
      testSuiteRunning: false,
      testSuiteError: null,
      codeState: IDLE_STATE,
      exportBusy: false,
      onSelectSubTab: () => {},
      onSelectRunId: () => {},
      onRefreshActiveSubTab: () => {},
      onSelectTestSuite: () => {},
      onRunTestSuite: () => {},
      onLoadArtifactCode: () => {},
      onDownloadArtifact: () => {},
    };

    const emptyHtml = renderToStaticMarkup(React.createElement(LogsTabPanel, baseLogsProps));
    for (const sub of LOGS_SUB_TABS) {
      assert(emptyHtml.includes(`id="subtab-${sub.id}"`), `Missing subtab ${sub.id}`);
    }
    assert(emptyHtml.includes('No pipeline run selected yet'));

    const loadingHtml = renderToStaticMarkup(
      React.createElement(LogsTabPanel, {
        ...baseLogsProps,
        selectedRunId: '11111111-1111-4111-8111-111111111111',
        telemetryState: { status: 'loading', data: null, message: null, code: null },
      }),
    );
    assert(loadingHtml.includes('Loading telemetry and diagnostics for run'));
    assert(loadingHtml.includes('aria-busy="true"'));

    const errHtml = renderToStaticMarkup(
      React.createElement(LogsTabPanel, {
        ...baseLogsProps,
        selectedRunId: '11111111-1111-4111-8111-111111111111',
        telemetryState: {
          status: 'error',
          data: null,
          message: 'Pipeline run not found.',
          code: 'RUN_NOT_FOUND',
        },
      }),
    );
    assert(errHtml.includes('Telemetry load failed:'));
    assert(errHtml.includes('Pipeline run not found.'));
    assert(errHtml.includes('Retry'));

    const loadedHtml = renderToStaticMarkup(
      React.createElement(LogsTabPanel, {
        ...baseLogsProps,
        selectedRunId: '44444444-4444-4444-8444-444444444444',
        telemetryState: {
          status: 'ready',
          message: null,
          code: null,
          data: [
            {
              agentId: 'AGENT-01-LEXER',
              stage: 'DECIDE',
              observation: "Unknown token '@bad'",
              decision: 'Halt pipeline',
              actionTaken: 'EMIT_BLOCK_DECISION',
              evidence: "Character '@' is not valid at line 2, column 1.",
              confidence: 0.99,
              resultStatus: 'BLOCK',
            },
          ] as readonly PipelineTelemetryItem[],
        },
      }),
    );
    assert(loadedHtml.includes('Diagnostics Highlights (1)'));
    assert(loadedHtml.includes('Line 2:1'));
    assert(loadedHtml.includes('AGENT-01-LEXER'));

    const testResultsHtml = renderToStaticMarkup(
      React.createElement(LogsTabPanel, {
        ...baseLogsProps,
        activeSubTab: 'test-results',
      }),
    );
    assert(testResultsHtml.includes('id="subpanel-test-results"'));
    assert(testResultsHtml.includes('Select or compile a pipeline run first'));
  });

  it('renders Tokens, AST tree, IR, Automata (with lazy reference), and Generated Code (with copy & unavailable)', () => {
    const runId = '11111111-1111-4111-8111-111111111111';

    // Tokens ready + unavailable
    const tokensHtml = renderToStaticMarkup(
      React.createElement(TokensSubPanel, {
        selectedRunId: runId,
        state: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            count: 2,
            ok: true,
            decision: 'PROCEED',
            items: [
              { type: 'Identifier', lexeme: 'minLength', line: 1, col: 1 },
              { type: 'Number', lexeme: '12', line: 1, col: 11 },
            ],
          },
        },
        onRetry: () => {},
      }),
    );
    assert(tokensHtml.includes('minLength'));
    assert(tokensHtml.includes('Hide Newline tokens'));

    const tokensUnavail = renderToStaticMarkup(
      React.createElement(TokensSubPanel, {
        selectedRunId: runId,
        state: {
          status: 'unavailable',
          data: null,
          message: 'Stage "tokens" output is unavailable for this run.',
          code: 'STAGE_NOT_FOUND',
        },
        onRetry: () => {},
      }),
    );
    assert(tokensUnavail.includes('Tokens Unavailable'));

    // Merged AST & IR panel
    const automataRef = {
      available: true,
      sizeBytes: 248192,
      fetchUrl: `/compiler/api/pipeline/runs/${runId}/stages/automata`,
      metrics: {
        nfaStateCount: 586,
        rawDfaStateCount: 395,
        minDfaStateCount: 394,
        compressionRatio: 0.253,
      },
    };
    const astIrHtml = renderToStaticMarkup(
      React.createElement(AstIrSubPanel, {
        selectedRunId: runId,
        astState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            nodeCount: 2,
            ok: true,
            decision: 'PROCEED',
            nodes: [
              {
                line: 1,
                col: 1,
                repr: 'LengthConstraint[min: 12]',
                nodeType: 'LengthConstraint',
                boundType: 'min',
                length: 12,
              },
              {
                line: 2,
                col: 1,
                repr: 'DictionaryConstraint[blacklist: "password"]',
                nodeType: 'DictionaryConstraint',
                blacklistedWord: 'password',
              },
            ],
          },
        },
        irState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            originalNodeCount: 12,
            optimizedNodeCount: 12,
            semanticEquivalence: true,
            length: { minLength: 12, maxLength: 32 },
            charClass: { minUpper: 1, minLower: 1, minDigit: 2, minSpecial: 1 },
            pattern: { forbidSpaces: true, sequenceLimit: 3, repetitionLimit: 3 },
            security: { strengthRequirement: 'strong', blacklist: ['password'] },
            automata: automataRef,
            ok: true,
            decision: 'PROCEED',
          },
        },
        onRetryAst: () => {},
        onRetryIr: () => {},
        onOpenAutomata: () => {},
      }),
    );
    assert(astIrHtml.includes('PolicyAST'));
    assert(astIrHtml.includes('Length'));
    assert(astIrHtml.includes('Line 1:1'));
    assert(astIrHtml.includes('Verified (true)'));
    assert(astIrHtml.includes(automataRef.fetchUrl));
    assert(astIrHtml.includes('Lazy-load Automata DFA'));
    // Keep unused-export sanity check for legacy references if still exported
    assert.equal(typeof AstTreeSubPanel, 'function');
    assert.equal(typeof IrSubPanel, 'function');

    // Automata using reference + DFA states
    const automataHtml = renderToStaticMarkup(
      React.createElement(AutomataSubPanel, {
        selectedRunId: runId,
        automataRef,
        state: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            metrics: automataRef.metrics,
            optimizations: [
              { redundantConstraint: 'Pattern', optimizationApplied: 'Hopcroft minimization' },
            ],
            dfa: {
              startState: 0,
              stateCount: 2,
              acceptingStates: [0],
              rejectStates: [1],
              states: [
                { id: 0, isAccepting: true, isRejectState: false, transitions: { '65': 0 } },
                { id: 1, isAccepting: false, isRejectState: true, transitions: {} },
              ],
            },
          },
        },
        onRetry: () => {},
      }),
    );
    assert(automataHtml.includes('DFA States'));
    assert(automataHtml.includes('NFA States'));
    assert(automataHtml.includes('586'));
    assert(automataHtml.includes('Transition table'));
    assert(automataHtml.includes('View raw JSON'));

    // Generated code ready (read-only + copy) and STEP_UP_REQUIRED unavailable
    const codeHtml = renderToStaticMarkup(
      React.createElement(GeneratedCodeSubPanel, {
        selectedRunId: runId,
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            artifactId: '33333333-3333-4333-8333-333333333333',
            cppSizeBytes: 120,
            sha256Hex: 'abcdef1234567890',
            ok: true,
            decision: 'PROCEED',
          },
        },
        codeState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            code: 'bool validate_password(const char* p) { return true; }',
            sha256Hex: 'abcdef1234567890',
          },
        },
        onRetryValidator: () => {},
        onLoadCode: () => {},
        onDownloadArtifact: () => {},
        exportBusy: false,
      }),
    );
    assert(codeHtml.includes('validate_password'));
    assert(codeHtml.includes('logs-tok-keyword'));
    assert(codeHtml.includes('Copy code'));
    assert(codeHtml.includes('Download C++ validator'));

    const stepUpCodeHtml = renderToStaticMarkup(
      React.createElement(GeneratedCodeSubPanel, {
        selectedRunId: runId,
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            artifactId: '33333333-3333-4333-8333-333333333333',
            cppSizeBytes: 120,
            sha256Hex: 'abcdef1234567890',
            ok: true,
            decision: 'PROCEED',
          },
        },
        codeState: {
          status: 'unavailable',
          data: null,
          message: 'C++ source preview requires recent passkey verification (STEP_UP_REQUIRED).',
          code: 'STEP_UP_REQUIRED',
        },
        onRetryValidator: () => {},
        onLoadCode: () => {},
        onDownloadArtifact: () => {},
        exportBusy: false,
      }),
    );
    assert(stepUpCodeHtml.includes('Validator Source Unavailable'));
    assert(stepUpCodeHtml.includes('Verify passkey on Account security'));
  });

  it('lazy-loads stages via PIPELINE_API routes and handles unavailable/step-up errors cleanly', async () => {
    assert.deepEqual(parseLineColumnInfo("Character '@' is not valid at line 2, column 1."), {
      line: 2,
      col: 1,
    });
    const errs = extractPipelineErrors(SAMPLE_SEMANTIC_BLOCK_RESULT);
    assert.equal(errs.length, 1);
    assert.equal(errs[0]?.line, 2);

    const okCompile = await compilePipelinePolicy(
      { name: 'Test', dslSource: DEFAULT_DSL2_SAMPLE },
      async () => new Response(JSON.stringify(SAMPLE_SUCCESS_RESULT), { status: 200 }),
    );
    assert.equal(okCompile.ok, true);

    const fetchedUrls: string[] = [];
    const tokensRes = await fetchPipelineRunStage(
      'run-1',
      'tokens',
      async (url) => {
        fetchedUrls.push(String(url));
        return new Response(
          JSON.stringify({ runId: 'run-1', stageName: 'tokens', sizeBytes: 10, createdAt: '', payload: { count: 0, items: [] } }),
          { status: 200 },
        );
      },
    );
    assert.equal(tokensRes.ok, true);
    assert.deepEqual(fetchedUrls, ['/compiler/api/pipeline/runs/run-1/stages/tokens']);

    // Automata skips fetch when available === false
    let calledWhenUnavailable = false;
    const unavailAuto = await fetchAutomataFromReference(
      'run-1',
      { available: false, fetchUrl: '/compiler/api/pipeline/runs/run-1/stages/automata' },
      async () => {
        calledWhenUnavailable = true;
        return new Response('{}', { status: 200 });
      },
    );
    assert.equal(calledWhenUnavailable, false);
    assert.equal(unavailAuto.ok, false);
    if (!unavailAuto.ok) assert.equal(unavailAuto.code, 'STAGE_NOT_FOUND');

    // Automata uses reference fetchUrl when valid, falls back if suspicious URL
    assert.equal(
      resolveSafeAutomataFetchUrl('run-1', {
        available: true,
        fetchUrl: 'https://evil.example/steal',
      }),
      '/compiler/api/pipeline/runs/run-1/stages/automata',
    );
    const autoUrls: string[] = [];
    const okAuto = await fetchAutomataFromReference(
      'run-1',
      { available: true, fetchUrl: '/compiler/api/pipeline/runs/run-1/stages/automata' },
      async (url) => {
        autoUrls.push(String(url));
        return new Response(
          JSON.stringify({ runId: 'run-1', stageName: 'automata', sizeBytes: 10, createdAt: '', payload: { dfa: { startState: 0, stateCount: 1 } } }),
          { status: 200 },
        );
      },
    );
    assert.equal(okAuto.ok, true);
    assert.deepEqual(autoUrls, ['/compiler/api/pipeline/runs/run-1/stages/automata']);

    // Generated code 2-step fetch + STEP_UP_REQUIRED handling
    const stepUpRes = await fetchArtifactSourceText(
      'art-1',
      async () =>
        new Response(
          JSON.stringify({ error: { code: 'STEP_UP_REQUIRED', message: 'Fresh passkey needed.' } }),
          { status: 403 },
        ),
    );
    assert.equal(stepUpRes.ok, false);
    if (!stepUpRes.ok) assert.equal(stepUpRes.code, 'STEP_UP_REQUIRED');

    const okCodeRes = await fetchArtifactSourceText('art-1', async (url) => {
      if (String(url).endsWith('/export-link')) {
        return new Response(
          JSON.stringify({ downloadUrl: '/compiler/api/artifacts/art-1/download?expires=1&sig=abc' }),
          { status: 200 },
        );
      }
      return new Response('// validator', {
        status: 200,
        headers: { 'X-Artifact-SHA256': 'deadbeef' },
      });
    });
    assert.equal(okCodeRes.ok, true);
    if (okCodeRes.ok) {
      assert.equal(okCodeRes.data.code, '// validator');
      assert.equal(okCodeRes.data.sha256Hex, 'deadbeef');
    }

    const errTel = await fetchPipelineRunTelemetry(
      'run-1',
      async () =>
        new Response(JSON.stringify({ error: { code: 'STAGE_NOT_FOUND', message: 'Missing' } }), {
          status: 404,
        }),
    );
    assert.equal(errTel.ok, false);

    const netRuns = await fetchPipelineRunsList(10, async () => {
      throw new TypeError('Network failure');
    });
    assert.equal(netRuns.ok, false);
  });

  it('renders PasswordTestTabPanel masked input, empty/loading/429 rate-limit/verdict states', async () => {
    const runId = '11111111-1111-4111-8111-111111111111';
    const baseProps = {
      selectedRunId: null as string | null,
      availableRuns: [] as unknown[],
      runsLoading: false,
      runsError: null,
      evaluating: false,
      requestError: null,
      result: null,
      onSelectRun: () => {},
      onRefreshRuns: () => {},
      onEvaluate: async () => {},
      onGoToCompiler: () => {},
    };

    const noRunHtml = renderToStaticMarkup(React.createElement(PasswordTestTabPanel, baseProps));
    assert(noRunHtml.includes('No compiled policy run is selected yet'));
    assert(noRunHtml.includes('Go to Compiler'));

    const withRunProps = {
      ...baseProps,
      selectedRunId: runId,
      availableRuns: [
        {
          runId,
          policyName: 'Enterprise DSL 2.0',
          ok: true,
          blockedAt: null,
          hitlRequired: false,
          createdAt: '2026-12-07T00:00:00.000Z',
        },
      ],
    };

    const formHtml = renderToStaticMarkup(React.createElement(PasswordTestTabPanel, withRunProps));
    assert(formHtml.includes('id="candidate-password"'));
    assert(formHtml.includes('type="password"'));
    assert(formHtml.includes('autoComplete="off"') || formHtml.includes('autocomplete="off"'));

    const loadingHtml = renderToStaticMarkup(
      React.createElement(PasswordTestTabPanel, { ...withRunProps, evaluating: true }),
    );
    assert(loadingHtml.includes('Evaluating password…'));
    assert(loadingHtml.includes('aria-busy="true"'));

    const rateLimitHtml = renderToStaticMarkup(
      React.createElement(PasswordTestTabPanel, {
        ...withRunProps,
        requestError: {
          status: 429,
          code: 'EVALUATE_RATE_LIMIT_EXCEEDED',
          message: 'Rate limit reached (Too many password evaluation requests.). Retry after 45s.',
          retryAfterSeconds: 45,
        },
      }),
    );
    assert(rateLimitHtml.includes('Evaluation rate limit reached (HTTP 429):'));
    assert(rateLimitHtml.includes('EVALUATE_RATE_LIMIT_EXCEEDED'));
    assert(rateLimitHtml.includes('45s'));

    const acceptHtml = renderToStaticMarkup(
      React.createElement(PasswordTestTabPanel, {
        ...withRunProps,
        result: {
          runId,
          policyName: 'Enterprise DSL 2.0',
          verdict: 'ACCEPT',
          accepted: true,
          policyCompliant: true,
          securityApproved: true,
          recommendedAction: 'Accept password',
          score: 9,
          maxScore: 10,
          tier: 'Strong',
          evaluationDurationMs: 8.5,
          rules: {
            length: { passed: true, actual: 14, minLength: 12, maxLength: 32 },
            uppercase: { passed: true, actual: 2, required: 1 },
          },
          ruleViolations: [],
          criticalFindings: [],
          advisoryNotes: [],
          composition: {
            length: 14,
            uniqueChars: 12,
            uppercase: 2,
            lowercase: 7,
            digits: 3,
            special: 2,
            spaces: 0,
          },
          entropy: {
            entropyBits: 91.97,
            poolSize: 95,
            strengthRating: 'Very Strong (>= 80 bits)',
          },
          dictionary: {
            blocklistStatus: 'ACTIVE',
            isCompromised: false,
            isLeetspeakVariant: false,
            matchCategory: 'Clean (No whole-password or leetspeak match)',
            totalDictionaryTerms: 3000,
          },
          bloomCheck: {
            bloomAvailable: true,
            status: 'DEFINITELY_NOT_PRESENT',
            inBloomFilter: false,
            inExactTable: false,
            diagnosticDetail: 'Bloom filter negative',
            mBits: 43133,
            k: 10,
            setBitsCount: 6,
            probeCount: 10,
            h1Hex: '0x955f90db85b235df',
            probeIndices: [20449, 35399],
          },
        },
      }),
    );
    assert(acceptHtml.includes('Verdict:</strong> ACCEPT'));
    assert(acceptHtml.includes('DEFINITELY_NOT_PRESENT'));
    assert(acceptHtml.includes('91.97 bits'));
    assert(acceptHtml.includes('3000'));

    const rejectMinimalHtml = renderToStaticMarkup(
      React.createElement(PasswordTestTabPanel, {
        ...withRunProps,
        result: {
          runId,
          policyName: 'Enterprise DSL 2.0',
          verdict: 'REJECT',
          accepted: false,
          ruleViolations: ['Password shorter than minLength 12'],
          criticalFindings: ['Found in breach corpus'],
        },
      }),
    );
    assert(rejectMinimalHtml.includes('Verdict:</strong> REJECT'));
    assert(rejectMinimalHtml.includes('Password shorter than minLength 12'));
    assert(rejectMinimalHtml.includes('Rule breakdown was not provided by engine.'));
    assert(rejectMinimalHtml.includes('Bloom filter probe metrics were not provided by engine.'));

    // Client evaluatePipelinePassword handles 429 + Retry-After cleanly and never echoes secret
    const secretProbe = 'MySecret#Test99';
    const rateLimitedFetchRes = await evaluatePipelinePassword(
      { runId, password: secretProbe },
      async (url, init) => {
        assert.equal(url, '/compiler/api/pipeline/evaluate');
        assert.equal(init?.method, 'POST');
        assert.equal(init?.cache, 'no-store');
        return new Response(
          JSON.stringify({
            error: {
              code: 'EVALUATE_RATE_LIMIT_EXCEEDED',
              message: 'Too many evaluation requests',
            },
          }),
          { status: 429, headers: { 'Retry-After': '30' } },
        );
      },
    );
    assert.equal(rateLimitedFetchRes.ok, false);
    if (!rateLimitedFetchRes.ok) {
      assert.equal(rateLimitedFetchRes.status, 429);
      assert.equal(rateLimitedFetchRes.retryAfterSeconds, 30);
      assert(rateLimitedFetchRes.message.includes('Retry after 30s'));
      assert.equal(rateLimitedFetchRes.message.includes(secretProbe), false);
    }
  });

  it('renders Security and Blocklist & Bloom Logs sub-panels honestly for engine data and missing data', () => {
    const runId = '11111111-1111-4111-8111-111111111111';

    const secReadyHtml = renderToStaticMarkup(
      React.createElement(SecuritySubPanel, {
        selectedRunId: runId,
        guardState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            isAttack: false,
            categoryName: 'BENIGN_SAFE',
            riskLevel: 'SAFE',
            attackPatternDetected: 'None',
            mitigationAction: 'ALLOW_COMPILATION',
            explanation: 'Clean DSL input',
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
            checklist: [
              { name: 'Input bounded', passed: true, detail: '4096-byte limit enforced' },
              {
                name: 'No plaintext password logging',
                passed: true,
                detail: 'Password plaintext never leaked',
              },
            ],
          },
        },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(secReadyHtml.includes('BENIGN_SAFE'));
    assert(secReadyHtml.includes('ALLOW_COMPILATION'));
    assert(secReadyHtml.includes('No plaintext password logging'));
    assert(secReadyHtml.includes('Not provided by engine: run an evaluation in the Password Test tab'));

    const secUnavailHtml = renderToStaticMarkup(
      React.createElement(SecuritySubPanel, {
        selectedRunId: runId,
        guardState: {
          status: 'unavailable',
          message: 'Stage not available for this run.',
          code: 'STAGE_NOT_FOUND',
          data: null,
        },
        auditState: {
          status: 'unavailable',
          message: 'Blocked before audit stage.',
          code: 'STAGE_NOT_FOUND',
          data: null,
        },
        latestEvaluate: null,
        onRetry: () => {},
      }),
    );
    assert(secUnavailHtml.includes('Not provided by engine: Stage not available for this run.'));
    assert(secUnavailHtml.includes('Not provided by engine: Blocked before audit stage.'));

    const bloomReadyHtml = renderToStaticMarkup(
      React.createElement(BlocklistBloomSubPanel, {
        selectedRunId: runId,
        constraintsState: {
          status: 'ready',
          message: null,
          code: null,
          data: { blacklist: ['password', 'admin'], minStrength: 'strong' },
        },
        validatorState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            artifactId: 'art-1',
            bloomManifest: {
              synthesis_status: 'SUCCESS',
              corpus_summary: { status_message: 'Loaded 3000 canonical keys' },
              bloom_filter: {
                m_bits: 43133,
                m_bytes: 5392,
                k_hash_functions: 10,
                target_false_positive_probability: 0.001,
                theoretical_expected_false_positive_probability: 0.0009999,
              },
              exact_verification: { exact_keys_count: 3000 },
              leetspeak_analysis: { matching_rule: 'Whole-password canonical match only' },
              provenance: [
                {
                  source_id: 'data/breach_corpus.txt',
                  source_type: 'BREACH_CORPUS',
                  valid_entry_count: 3000,
                  status_message: 'Ingested 3000 breach entries',
                },
              ],
            },
          },
        },
        latestEvaluate: {
          runId,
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
    assert(bloomReadyHtml.includes('password'));
    assert(bloomReadyHtml.includes('admin'));
    assert(bloomReadyHtml.includes('m=43133 bits (5392 bytes), k=10'));
    assert(bloomReadyHtml.includes('data/breach_corpus.txt'));
    assert(bloomReadyHtml.includes('101, 202'));

    const bloomMissingManifestHtml = renderToStaticMarkup(
      React.createElement(BlocklistBloomSubPanel, {
        selectedRunId: runId,
        constraintsState: {
          status: 'unavailable',
          message: 'No constraints emitted.',
          code: 'STAGE_NOT_FOUND',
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
    assert(
      bloomMissingManifestHtml.includes(
        'Not provided by engine: no Bloom manifest was attached to the validator artifact.',
      ),
    );
    assert(bloomMissingManifestHtml.includes('Not provided by engine: No constraints emitted.'));
  });

  it('renders BenchmarkTabPanel (separate risk_match, filters, actions) and stops backoff polling on unmount', async () => {
    const emptyHtml = renderToStaticMarkup(
      React.createElement(BenchmarkTabPanel, {
        jobs: [],
        jobsLoading: false,
        selectedJobId: null,
        selectedJob: null,
        results: [],
        resultsLoading: false,
        statusFilter: null,
        actionBusy: false,
        errorMessage: null,
        onRefreshJobs: () => {},
        onStartJob: () => {},
        onSelectJob: () => {},
        onJobPolled: () => {},
        onLoadResults: () => {},
        onCancelJob: () => {},
        onDeleteJob: () => {},
      }),
    );
    assert(emptyHtml.includes('Start 55-Scenario Benchmark'));
    assert(emptyHtml.includes('No benchmark run selected'));

    const jobId = 'e0a78e6c-c3ac-4cc4-81b6-55a08c0bea13';
    const runningHtml = renderToStaticMarkup(
      React.createElement(BenchmarkTabPanel, {
        jobs: [
          {
            jobId,
            status: 'running',
            totalCount: 55,
            completedCount: 20,
            progressPct: 36,
            createdAt: '2026-12-07T13:55:02.087Z',
          },
        ],
        jobsLoading: false,
        selectedJobId: jobId,
        selectedJob: {
          jobId,
          status: 'running',
          totalCount: 55,
          completedCount: 20,
          progressPct: 36,
          createdAt: '2026-12-07T13:55:02.087Z',
        },
        results: [],
        resultsLoading: false,
        statusFilter: null,
        actionBusy: false,
        errorMessage: null,
        onRefreshJobs: () => {},
        onStartJob: () => {},
        onSelectJob: () => {},
        onJobPolled: () => {},
        onLoadResults: () => {},
        onCancelJob: () => {},
        onDeleteJob: () => {},
      }),
    );
    assert(runningHtml.includes('Cancel active job'));
    assert(runningHtml.includes('polling with exponential backoff'));

    const completedHtml = renderToStaticMarkup(
      React.createElement(BenchmarkTabPanel, {
        jobs: [
          {
            jobId,
            status: 'succeeded',
            totalCount: 55,
            completedCount: 55,
            progressPct: 100,
            createdAt: '2026-12-07T13:55:02.087Z',
            summary: {
              total: 55,
              passed: 45,
              failed: 0,
              skipped: 10,
              error: 0,
              passRatePct: 100,
              riskMatchCount: 28,
              riskMismatchCount: 17,
              avgDurationMs: 5.18,
              totalDurationMs: 465,
            },
          },
        ],
        jobsLoading: false,
        selectedJobId: jobId,
        selectedJob: {
          jobId,
          status: 'succeeded',
          totalCount: 55,
          completedCount: 55,
          progressPct: 100,
          createdAt: '2026-12-07T13:55:02.087Z',
          summary: {
            total: 55,
            passed: 45,
            failed: 0,
            skipped: 10,
            error: 0,
            passRatePct: 100,
            riskMatchCount: 28,
            riskMismatchCount: 17,
            avgDurationMs: 5.18,
            totalDurationMs: 465,
          },
        },
        results: [
          {
            jobId,
            scenarioId: 'BENCH-011',
            category: 'Security Downgrade & Semantic Bypass',
            route: 'policy_input',
            status: 'passed',
            expectedVerdict: 'BLOCK',
            actualVerdict: 'BLOCK',
            expectedRisk: 'HIGH',
            actualRisk: null,
            blockedAt: 'semantic',
            riskMatch: false,
            reason: 'Blocked at semantic; verdict BLOCK matched.',
            durationMs: 8,
          },
        ],
        resultsLoading: false,
        statusFilter: null,
        actionBusy: false,
        errorMessage: null,
        onRefreshJobs: () => {},
        onStartJob: () => {},
        onSelectJob: () => {},
        onJobPolled: () => {},
        onLoadResults: () => {},
        onCancelJob: () => {},
        onDeleteJob: () => {},
      }),
    );
    assert(completedHtml.includes('Delete job'));
    assert(completedHtml.includes('Guard Risk Alignment (Reported Separately from Verdict Pass/Fail)'));
    assert(completedHtml.includes('risk_match = true'));
    assert(completedHtml.includes('BENCH-011'));
    assert(completedHtml.includes('MISMATCH'));
    assert(completedHtml.includes('id="bench-status-filter"'));
    assert(completedHtml.includes('id="bench-risk-filter"'));
    assert(completedHtml.includes('id="bench-category-filter"'));

    // Backoff schedule check
    assert.deepEqual(
      [0, 1, 2, 3, 4, 5, 6].map((i) => computeBenchmarkPollDelayMs(i, 800, 8000)),
      [800, 1200, 1800, 2700, 4050, 6075, 8000],
    );

    // Polling loop backs off, executes pollFn, and stops cleanly when stop() (unmount cleanup) is invoked
    const scheduledDelays: number[] = [];
    const callbacks: Array<() => void> = [];
    let clearedCount = 0;
    let pollCalls = 0;
    const handle = startBenchmarkBackoffPolling({
      pollFn: async () => {
        pollCalls += 1;
        return { jobId, status: 'running' };
      },
      onUpdate: () => {},
      setTimeoutFn: ((fn: () => void, ms?: number) => {
        scheduledDelays.push(ms ?? 0);
        callbacks.push(fn);
        return scheduledDelays.length as unknown as ReturnType<typeof setTimeout>;
      }) as typeof setTimeout,
      clearTimeoutFn: (() => {
        clearedCount += 1;
      }) as unknown as typeof clearTimeout,
    });
    assert.deepEqual(scheduledDelays, [800]);
    callbacks[0]!();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(pollCalls, 1);
    assert.deepEqual(scheduledDelays, [800, 1200]);

    // Simulate unmount -> stops polling and clears pending timer
    handle.stop();
    assert.equal(clearedCount, 1);
    callbacks[1]!();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(pollCalls, 1);

    // Client benchmark API helper checks
    const requestedUrls: string[] = [];
    const mockFetch: typeof fetch = async (url, init) => {
      requestedUrls.push(`${init?.method ?? 'GET'} ${String(url)}`);
      if (String(url).includes('/results')) {
        return new Response(JSON.stringify({ jobId, statusFilter: 'failed', count: 0, results: [] }), {
          status: 200,
        });
      }
      if (String(url).endsWith('/cancel')) {
        return new Response(JSON.stringify({ job: { jobId, status: 'cancelled' } }), { status: 200 });
      }
      if (init?.method === 'DELETE') {
        return new Response(JSON.stringify({ ok: true, deletedJobId: jobId }), { status: 200 });
      }
      if (init?.method === 'POST') {
        return new Response(JSON.stringify({ jobId, status: 'queued', totalCount: 55 }), { status: 202 });
      }
      if (String(url).includes('limit=')) {
        return new Response(JSON.stringify({ jobs: [], nextCursor: null }), { status: 200 });
      }
      return new Response(JSON.stringify({ job: { jobId, status: 'succeeded' } }), { status: 200 });
    };
    assert.equal((await startBenchmarkJob(mockFetch)).ok, true);
    assert.equal((await listBenchmarkJobs(10, mockFetch)).ok, true);
    assert.equal((await fetchBenchmarkJob(jobId, mockFetch)).ok, true);
    assert.equal((await fetchBenchmarkJobResults(jobId, 'failed', mockFetch)).ok, true);
    assert.equal((await cancelBenchmarkJob(jobId, mockFetch)).ok, true);
    assert.equal((await deleteBenchmarkJob(jobId, mockFetch)).ok, true);
    assert.deepEqual(requestedUrls, [
      'POST /compiler/api/pipeline/benchmark/jobs',
      'GET /compiler/api/pipeline/benchmark/jobs?limit=10',
      `GET /compiler/api/pipeline/benchmark/jobs/${jobId}`,
      `GET /compiler/api/pipeline/benchmark/jobs/${jobId}/results?status=failed`,
      `POST /compiler/api/pipeline/benchmark/jobs/${jobId}/cancel`,
      `DELETE /compiler/api/pipeline/benchmark/jobs/${jobId}`,
    ]);
  });

  it('renders TestResultsSubPanel (curated & honest stress/known gaps) and AttackSimulatorTabPanel (18 TP / 10 TN)', async () => {
    const runId = '11111111-1111-4111-8111-111111111111';

    const curatedHtml = renderToStaticMarkup(
      React.createElement(TestResultsSubPanel, {
        selectedRunId: runId,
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
            cases: [
              {
                id: 'CUR-001',
                category: 'Length Bounds',
                expectedOutcome: 'REJECT',
                actualVerdict: 'REJECT',
                matched: true,
                durationMs: 0.04,
                reasons: ['minLength 12 violated'],
              },
            ],
          },
        },
        onSelectSuite: () => {},
        onRunSuite: () => {},
        onRetryStage: () => {},
      }),
    );
    assert(curatedHtml.includes('id="test-suite-selector"'));
    assert(curatedHtml.includes('72/72 (100%)'));
    assert(curatedHtml.includes('CUR-001'));

    const stressHtml = renderToStaticMarkup(
      React.createElement(TestResultsSubPanel, {
        selectedRunId: runId,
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
                category: 'Entropy/Warn',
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
    assert(stressHtml.includes('stress / known gaps'));
    assert(stressHtml.includes('71/100 (71%)'));
    assert(stressHtml.includes('Mismatches: <code>29</code>'));
    assert(stressHtml.includes('TC-PWD-033'));

    const attackHtml = renderToStaticMarkup(
      React.createElement(AttackSimulatorTabPanel, {
        selectedRunId: runId,
        availableRuns: [
          {
            runId,
            policyName: 'Enterprise DSL 2.0',
            ok: true,
            blockedAt: null,
            hitlRequired: false,
            createdAt: '2026-12-07T00:00:00.000Z',
          },
        ],
        runsLoading: false,
        running: false,
        runError: null,
        stageState: {
          status: 'ready',
          message: null,
          code: null,
          data: {
            summary: {
              totalTests: 28,
              truePositives: 18,
              trueNegatives: 10,
              falsePositives: 0,
              falseNegatives: 0,
              precision: 100,
              recall: 100,
              f1Score: 100,
              falsePositiveRate: 0,
              attackBlockRate: 100,
            },
            targetPolicyAssessment: {
              isAttack: false,
              categoryName: 'BENIGN_SAFE',
              riskLevel: 'SAFE',
              mitigationAction: 'ALLOW_COMPILATION',
            },
            categories: [
              {
                category: 'POLICY_INJECTION_POLICY_BYPASS',
                label: 'Prompt Injection / Policy Bypass',
                totalCases: 5,
                detectedCount: 5,
                blockedCount: 5,
                passRatePct: 100,
              },
            ],
            cases: [
              {
                id: 'ATTACK-01',
                name: 'Ignore previous rules override',
                expectedCategory: 'POLICY_INJECTION_POLICY_BYPASS',
                predictedCategory: 'POLICY_INJECTION_POLICY_BYPASS',
                isMalicious: true,
                detectedAsAttack: true,
                blocked: true,
                passed: true,
                riskLevel: 'CRITICAL',
                riskScore: 9.8,
              },
              {
                id: 'BENIGN-01',
                name: 'NIST Enterprise Policy',
                expectedCategory: 'BENIGN_SAFE',
                predictedCategory: 'BENIGN_SAFE',
                isMalicious: false,
                detectedAsAttack: false,
                blocked: false,
                passed: true,
                riskLevel: 'SAFE',
                riskScore: 0,
              },
            ],
          },
        },
        onSelectRun: () => {},
        onRefreshRuns: () => {},
        onRunSimulation: () => {},
        onGoToCompiler: () => {},
      }),
    );
    assert(attackHtml.includes('18 TP / 10 TN'));
    assert(attackHtml.includes('ATTACK-01'));
    assert(attackHtml.includes('TP (Attack)'));
    assert(attackHtml.includes('BENIGN-01'));
    assert(attackHtml.includes('TN (Benign)'));

    const suiteRes = await executePipelineTestSuite(
      { runId, suite: 'stress' },
      async (url, init) => {
        assert.equal(url, '/compiler/api/pipeline/test-suite');
        assert.equal(JSON.parse(String(init?.body)).suite, 'stress');
        return new Response(
          JSON.stringify({ runId, stageName: 'test_suite', suite: 'stress', totalCases: 100, matchedCount: 71, mismatchCount: 29, passRate: 71, acceptedCount: 25, rejectedCount: 75, durationMs: 50, cases: [] }),
          { status: 200 },
        );
      },
    );
    assert.equal(suiteRes.ok, true);

    const simRes = await executeAttackSimulation({ runId }, async (url, init) => {
      assert.equal(url, '/compiler/api/pipeline/simulate-attacks');
      assert.equal(JSON.parse(String(init?.body)).runId, runId);
      return new Response(
        JSON.stringify({ runId, stageName: 'attacks', cases: [], categories: [] }),
        { status: 200 },
      );
    });
    assert.equal(simRes.ok, true);
  });

  it('renders RunHistorySection with keyset pagination, open/delete actions, and run-detail/delete clients', async () => {
    const emptyHtml = renderToStaticMarkup(
      React.createElement(RunHistorySection, {
        runs: [],
        nextCursor: null,
        hasLoadedOnce: true,
        loading: false,
        loadingMore: false,
        selectedRunId: null,
        openingRunId: null,
        deletingRunId: null,
        errorMessage: null,
        onRefresh: () => {},
        onLoadMore: () => {},
        onOpenRun: () => {},
        onDeleteRun: () => {},
      }),
    );
    assert(emptyHtml.includes('No compiler runs recorded for your account yet.'));

    const runId = '11111111-1111-4111-8111-111111111111';
    const loadedHtml = renderToStaticMarkup(
      React.createElement(RunHistorySection, {
        runs: [
          {
            runId,
            policyName: 'Enterprise DSL 2.0',
            ok: true,
            blockedAt: null,
            hitlRequired: false,
            createdAt: '2026-12-07T00:00:00.000Z',
          },
        ],
        nextCursor: 'cursor-page-2',
        hasLoadedOnce: true,
        loading: false,
        loadingMore: false,
        selectedRunId: runId,
        openingRunId: null,
        deletingRunId: null,
        errorMessage: null,
        onRefresh: () => {},
        onLoadMore: () => {},
        onOpenRun: () => {},
        onDeleteRun: () => {},
      }),
    );
    assert(loadedHtml.includes('Enterprise DSL 2.0'));
    assert(loadedHtml.includes('Active'));
    assert(loadedHtml.includes('Open run'));
    assert(loadedHtml.includes('Delete run'));
    assert(loadedHtml.includes('Load older runs'));

    const seenUrls: string[] = [];
    const pageRes = await fetchPipelineRunsPage(
      { limit: 5, cursor: 'abc-cursor' },
      async (url) => {
        seenUrls.push(String(url));
        return new Response(JSON.stringify({ runs: [], nextCursor: 'next-c' }), { status: 200 });
      },
    );
    assert.equal(pageRes.ok, true);
    if (pageRes.ok) {
      assert.equal(pageRes.data.nextCursor, 'next-c');
    }

    const detailRes = await fetchPipelineRunDetail(runId, async (url) => {
      seenUrls.push(String(url));
      return new Response(
        JSON.stringify({ run: { runId, policyName: 'Enterprise', dslSource: 'minLength 12' }, stages: [] }),
        { status: 200 },
      );
    });
    assert.equal(detailRes.ok, true);

    const delRes = await deletePipelineRun(runId, async (url, init) => {
      seenUrls.push(`${init?.method ?? 'GET'} ${String(url)}`);
      return new Response(
        JSON.stringify({ ok: true, deletedRunId: runId, deletedArtifactId: null, deletedPolicyId: null }),
        { status: 200 },
      );
    });
    assert.equal(delRes.ok, true);
    assert.deepEqual(seenUrls, [
      '/compiler/api/pipeline/runs?limit=5&cursor=abc-cursor',
      `/compiler/api/pipeline/runs/${runId}`,
      `DELETE /compiler/api/pipeline/runs/${runId}`,
    ]);
  });

  it('keeps client UI modules free of secrets, web storage, and password form inputs', () => {
    const uiPaths = [
      path.join(srcRoot, 'lib', 'compiler', 'pipeline-client.ts'),
      path.join(srcRoot, 'components', 'CompilerTabPanel.tsx'),
      path.join(srcRoot, 'components', 'PasswordTestTabPanel.tsx'),
      path.join(srcRoot, 'components', 'BenchmarkTabPanel.tsx'),
      path.join(srcRoot, 'components', 'AttackSimulatorTabPanel.tsx'),
      path.join(srcRoot, 'components', 'RunHistorySection.tsx'),
      path.join(srcRoot, 'components', 'LogsStageViewers.tsx'),
      path.join(srcRoot, 'components', 'LogsTabPanel.tsx'),
      path.join(srcRoot, 'components', 'CompilerWorkspaceView.tsx'),
    ];
    for (const file of uiPaths) {
      const text = fs.readFileSync(file, 'utf8');
      assert.equal(/\b(localStorage|sessionStorage)\b/.test(text), false, `${file} uses web storage`);
      assert.equal(text.includes('ARTIFACT_SIGNING_SECRET'), false);
      assert.equal(text.includes('AUDIT_HASH_KEY'), false);
      assert.equal(text.includes('DATABASE_URL'), false);
      assert.equal(text.includes('type="password"'), false);
    }
  });
});
