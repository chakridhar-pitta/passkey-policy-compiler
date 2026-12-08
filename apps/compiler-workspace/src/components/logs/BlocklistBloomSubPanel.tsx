'use client';

import { useId, useMemo, useState } from 'react';
import type {
  BloomManifestPayload,
  ConstraintsStageResult,
  PipelineEvaluateResponse,
  ValidatorStagePayload,
} from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import {
  EmptyState,
  ErrorState,
  KpiTile,
  LoadingSkeleton,
  RawJsonDrawer,
  SectionCard,
  StatusBadge,
} from './ui';

export interface BlocklistBloomSubPanelProps {
  readonly selectedRunId: string | null;
  readonly validatorState: StageSlotState<ValidatorStagePayload>;
  readonly constraintsState: StageSlotState<ConstraintsStageResult>;
  readonly latestEvaluate: PipelineEvaluateResponse | null;
  readonly onRetry: () => void;
}

const MISSING_TEXT = 'Not provided by engine';
const BLOCKLIST_CHIP_CAP = 100;

function formatEngineField(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined || value === '') {
    return MISSING_TEXT;
  }
  if (typeof value === 'boolean') {
    return value ? 'Yes' : 'No';
  }
  return String(value);
}

function getSynthesisTone(status: string | undefined): 'success' | 'warning' | 'danger' | 'neutral' {
  if (!status) {
    return 'neutral';
  }
  const normalized = status.trim().toUpperCase();
  if (normalized === 'SUCCESS' || normalized === 'PASS' || normalized === 'READY') {
    return 'success';
  }
  if (normalized === 'FAIL' || normalized === 'FAILED' || normalized === 'ERROR') {
    return 'danger';
  }
  if (normalized === 'SKIPPED' || normalized === 'WARN' || normalized === 'WARNING') {
    return 'warning';
  }
  return 'neutral';
}

function getProbeTone(
  status: string | undefined,
  inExactTable: boolean | undefined,
): 'success' | 'warning' | 'danger' | 'neutral' {
  if (inExactTable || status === 'EXACT_MATCH_CONFIRMED') {
    return 'danger';
  }
  if (status === 'DEFINITELY_NOT_PRESENT') {
    return 'success';
  }
  if (status === 'BLOOM_FALSE_POSITIVE' || status === 'FALSE_POSITIVE') {
    return 'warning';
  }
  return 'neutral';
}

export function BlocklistBloomSubPanel({
  selectedRunId,
  validatorState,
  constraintsState,
  latestEvaluate,
  onRetry,
}: Readonly<BlocklistBloomSubPanelProps>) {
  const searchInputId = useId();
  const [searchQuery, setSearchQuery] = useState('');
  const [showAllWords, setShowAllWords] = useState(false);

  const manifest = (validatorState.data?.bloomManifest ?? null) as BloomManifestPayload | null;
  const constraints = constraintsState.data;
  const matchingEvaluate =
    latestEvaluate && latestEvaluate.runId === selectedRunId ? latestEvaluate : null;
  const bloomCheck = matchingEvaluate?.bloomCheck ?? null;
  const dictionary = matchingEvaluate?.dictionary ?? null;

  const blacklistWords = useMemo(
    () => (Array.isArray(constraints?.blacklist) ? constraints.blacklist : []),
    [constraints],
  );

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredWords = useMemo(() => {
    if (!normalizedQuery) {
      return blacklistWords;
    }
    return blacklistWords.filter((word) => word.toLowerCase().includes(normalizedQuery));
  }, [blacklistWords, normalizedQuery]);

  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="Select or compile a pipeline run first to inspect the policy blacklist and synthesized Bloom filter manifest."
        />
      </div>
    );
  }

  const bf = manifest?.bloom_filter ?? null;
  const exactKeysCount = manifest?.exact_verification?.exact_keys_count;
  const mBits = bf?.m_bits;
  const mBytes = bf?.m_bytes;
  const kHashes = bf?.k_hash_functions;
  const targetFpr = bf?.target_false_positive_probability;
  const theoreticalFpr = bf?.theoretical_expected_false_positive_probability;

  const blocklistKpiValue =
    constraints && Array.isArray(constraints.blacklist)
      ? String(constraints.blacklist.length)
      : MISSING_TEXT;
  const blocklistKpiHint =
    typeof exactKeysCount === 'number'
      ? `Exact table: ${exactKeysCount.toLocaleString('en-US')} keys`
      : constraints?.minStrength
        ? `Min strength: ${constraints.minStrength}`
        : undefined;

  const bitsKpiValue =
    typeof mBits === 'number' ? `${mBits.toLocaleString('en-US')} bits` : MISSING_TEXT;
  const bitsKpiHint =
    typeof mBytes === 'number' ? `${mBytes.toLocaleString('en-US')} bytes` : undefined;

  const kpiHashesValue = typeof kHashes === 'number' ? String(kHashes) : MISSING_TEXT;
  const kpiHashesHint = bf?.hashing_algorithm ?? manifest?.synthesis_status ?? undefined;

  const fprKpiValue = typeof targetFpr === 'number' ? String(targetFpr) : MISSING_TEXT;
  const fprKpiHint =
    typeof theoreticalFpr === 'number' ? `Theoretical: ${theoreticalFpr}` : undefined;

  const visibleWords =
    showAllWords || filteredWords.length <= BLOCKLIST_CHIP_CAP
      ? filteredWords
      : filteredWords.slice(0, BLOCKLIST_CHIP_CAP);

  const hasProbeRatio =
    bloomCheck !== null &&
    typeof bloomCheck.probeCount === 'number' &&
    bloomCheck.probeCount > 0 &&
    typeof bloomCheck.setBitsCount === 'number' &&
    bloomCheck.setBitsCount >= 0;

  const probeRatio =
    hasProbeRatio && bloomCheck.probeCount && typeof bloomCheck.setBitsCount === 'number'
      ? Math.min(1, Math.max(0, bloomCheck.setBitsCount / bloomCheck.probeCount))
      : 0;
  const probeBarFill =
    probeRatio >= 1 && bloomCheck?.inExactTable
      ? '#DC2626'
      : probeRatio >= 1
        ? '#D97706'
        : '#2563EB';
  const probeSvgWidth = 320;
  const probeBarWidth = Math.round(probeSvgWidth * probeRatio);

  const rawPayload = {
    constraints: constraints ?? null,
    bloomManifest: manifest ?? null,
    bloomCheck: bloomCheck ?? null,
    dictionary: dictionary ?? null,
  };

  return (
    <div className="logs-kit">
      <div className="logs-kpi-grid" role="region" aria-label="Blocklist and Bloom summary metrics">
        <KpiTile
          label="DSL blocklist words"
          value={blocklistKpiValue}
          {...(blocklistKpiHint ? { hint: blocklistKpiHint } : {})}
          accent={blocklistKpiValue !== MISSING_TEXT ? 'info' : 'default'}
        />
        <KpiTile
          label="Bloom filter size (m)"
          value={bitsKpiValue}
          {...(bitsKpiHint ? { hint: bitsKpiHint } : {})}
        />
        <KpiTile
          label="Hash functions (k)"
          value={kpiHashesValue}
          {...(kpiHashesHint ? { hint: kpiHashesHint } : {})}
        />
        <KpiTile
          label="False-positive rate"
          value={fprKpiValue}
          {...(fprKpiHint ? { hint: fprKpiHint } : {})}
        />
      </div>

      <SectionCard
        title="DSL Policy Blocklist"
        subtitle="Configured forbid/blacklist tokens from semantic constraints (stage: constraints)"
        actions={
          constraints?.minStrength ? (
            <StatusBadge
              status={constraints.minStrength}
              label={`Min strength: ${constraints.minStrength}`}
              tone="info"
            />
          ) : undefined
        }
      >
        {constraintsState.status === 'idle' || constraintsState.status === 'loading' ? (
          <LoadingSkeleton label="Loading semantic constraints…" rows={2} />
        ) : constraintsState.status === 'error' ? (
          <ErrorState
            title="Failed to load constraints stage"
            message={constraintsState.message ?? 'Unknown constraints stage error.'}
            onRetry={onRetry}
          />
        ) : constraintsState.status === 'unavailable' || !constraints ? (
          <EmptyState
            title="Not provided by engine"
            description={`Not provided by engine: ${
              constraintsState.message ?? 'Constraints stage was not recorded for this run.'
            }`}
          />
        ) : blacklistWords.length === 0 ? (
          <EmptyState
            title="None configured in DSL"
            description="No inline DSL blacklist tokens were specified; static breach-corpus lookup still applies when compiled."
          />
        ) : (
          <div className="logs-bloom-stack">
            <div className="logs-toolbar">
              <div className="logs-search-wrap">
                <label className="logs-sr-only" htmlFor={searchInputId}>
                  Filter blocklist words
                </label>
                <input
                  id={searchInputId}
                  type="search"
                  className="logs-search-input"
                  value={searchQuery}
                  onChange={(event) => {
                    setSearchQuery(event.target.value);
                    setShowAllWords(false);
                  }}
                  placeholder="Search blocklist words…"
                  aria-label="Filter blocklist words"
                />
              </div>
              <span className="logs-bloom-meta">
                Showing {visibleWords.length} of {filteredWords.length} matching ({blacklistWords.length}{' '}
                total)
              </span>
            </div>

            {filteredWords.length === 0 ? (
              <EmptyState
                title="No matching blocklist words"
                description={`No configured blocklist word matches "${searchQuery.trim()}".`}
                action={
                  <button
                    type="button"
                    className="logs-btn logs-btn-secondary logs-btn-sm"
                    onClick={() => setSearchQuery('')}
                  >
                    Clear search
                  </button>
                }
              />
            ) : (
              <>
                <ul className="logs-blocklist-chips" aria-label="Configured DSL blocklist words">
                  {visibleWords.map((word, index) => (
                    <li key={`${index}-${word}`} className="logs-blocklist-chip">
                      <code>{word}</code>
                    </li>
                  ))}
                </ul>
                {filteredWords.length > BLOCKLIST_CHIP_CAP ? (
                  <div>
                    <button
                      type="button"
                      className="logs-btn logs-btn-secondary logs-btn-sm"
                      onClick={() => setShowAllWords((prev) => !prev)}
                    >
                      {showAllWords
                        ? `Show first ${BLOCKLIST_CHIP_CAP}`
                        : `Show all (${filteredWords.length})`}
                    </button>
                  </div>
                ) : null}
              </>
            )}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Static RODATA Bloom Filter Summary"
        subtitle="Compiled breach corpus manifest and exact-verification table (stage: validator)"
        actions={
          manifest?.synthesis_status ? (
            <StatusBadge
              status={manifest.synthesis_status}
              tone={getSynthesisTone(manifest.synthesis_status)}
            />
          ) : undefined
        }
      >
        {validatorState.status === 'idle' || validatorState.status === 'loading' ? (
          <LoadingSkeleton label="Loading validator Bloom manifest…" rows={4} />
        ) : validatorState.status === 'error' ? (
          <ErrorState
            title="Failed to load validator stage"
            message={validatorState.message ?? 'Unknown validator stage error.'}
            onRetry={onRetry}
          />
        ) : validatorState.status === 'unavailable' ? (
          <EmptyState
            title="Not provided by engine"
            description={`Not provided by engine: ${
              validatorState.message ?? 'Validator stage did not run for this policy.'
            }`}
          />
        ) : !manifest ? (
          <EmptyState
            title="Not provided by engine"
            description="Not provided by engine: no Bloom manifest was attached to the validator artifact."
          />
        ) : (
          <div className="logs-bloom-stack">
            <dl className="logs-bloom-stats-grid">
              <div className="logs-bloom-stat">
                <dt>Filter Geometry</dt>
                <dd>
                  {bf
                    ? `m=${formatEngineField(bf.m_bits)} bits (${formatEngineField(bf.m_bytes)} bytes), k=${formatEngineField(bf.k_hash_functions)}`
                    : MISSING_TEXT}
                </dd>
              </div>
              <div className="logs-bloom-stat">
                <dt>Hashing Algorithm</dt>
                <dd>{formatEngineField(bf?.hashing_algorithm)}</dd>
              </div>
              <div className="logs-bloom-stat">
                <dt>Exact Canonical Keys</dt>
                <dd>{formatEngineField(manifest.exact_verification?.exact_keys_count)}</dd>
              </div>
              <div className="logs-bloom-stat">
                <dt>Embedded Table Size</dt>
                <dd>
                  {typeof manifest.exact_verification?.total_embedded_bytes === 'number'
                    ? `${manifest.exact_verification.total_embedded_bytes.toLocaleString('en-US')} bytes`
                    : MISSING_TEXT}
                </dd>
              </div>
              <div className="logs-bloom-stat">
                <dt>Corpus Summary</dt>
                <dd>{formatEngineField(manifest.corpus_summary?.status_message)}</dd>
              </div>
              <div className="logs-bloom-stat">
                <dt>Leetspeak Heuristic</dt>
                <dd>{formatEngineField(manifest.leetspeak_analysis?.matching_rule)}</dd>
              </div>
            </dl>

            <div className="logs-bloom-probe-box">
              <div className="logs-bloom-probe-header">
                <div>
                  <h4 className="logs-bloom-probe-title">Latest Evaluation Bloom &amp; Dictionary Probe</h4>
                  <p className="logs-bloom-meta">
                    {bloomCheck || dictionary
                      ? `Live runtime probe for run ${selectedRunId}`
                      : 'Compile-time manifest only — no bit-array fill ratio is emitted by engine'}
                  </p>
                </div>
                {bloomCheck?.status ? (
                  <StatusBadge
                    status={bloomCheck.status}
                    tone={getProbeTone(bloomCheck.status, bloomCheck.inExactTable)}
                  />
                ) : null}
              </div>

              {bloomCheck || dictionary ? (
                <div className="logs-bloom-stack">
                  {hasProbeRatio ? (
                    <div className="logs-bloom-svg-wrap">
                      <svg
                        className="logs-bloom-probe-svg"
                        width={probeSvgWidth}
                        height={28}
                        viewBox={`0 0 ${probeSvgWidth} 28`}
                        role="img"
                        aria-label={`Probe bit hits: ${bloomCheck.setBitsCount} of ${bloomCheck.probeCount} probe positions set (${Math.round(probeRatio * 100)}%)`}
                      >
                        <rect
                          x={0}
                          y={8}
                          width={probeSvgWidth}
                          height={12}
                          rx={6}
                          fill="#E2E8F0"
                        />
                        {probeBarWidth > 0 ? (
                          <rect
                            x={0}
                            y={8}
                            width={probeBarWidth}
                            height={12}
                            rx={6}
                            fill={probeBarFill}
                          />
                        ) : null}
                      </svg>
                      <span className="logs-bloom-meta">
                        {bloomCheck.setBitsCount} / {bloomCheck.probeCount} probed bits set (
                        {Math.round(probeRatio * 100)}%)
                      </span>
                    </div>
                  ) : null}

                  <dl className="logs-bloom-stats-grid">
                    <div className="logs-bloom-stat">
                      <dt>Bloom Status</dt>
                      <dd>
                        <code>{formatEngineField(bloomCheck?.status)}</code>
                      </dd>
                    </div>
                    <div className="logs-bloom-stat">
                      <dt>In Bloom / Exact Table</dt>
                      <dd>
                        {formatEngineField(bloomCheck?.inBloomFilter)} /{' '}
                        {formatEngineField(bloomCheck?.inExactTable)}
                      </dd>
                    </div>
                    <div className="logs-bloom-stat">
                      <dt>Dictionary Status</dt>
                      <dd>{formatEngineField(dictionary?.blocklistStatus)}</dd>
                    </div>
                    <div className="logs-bloom-stat">
                      <dt>Match Category</dt>
                      <dd>{formatEngineField(dictionary?.matchCategory)}</dd>
                    </div>
                    <div className="logs-bloom-stat">
                      <dt>Probes / Set Bits</dt>
                      <dd>
                        {formatEngineField(bloomCheck?.probeCount)} /{' '}
                        {formatEngineField(bloomCheck?.setBitsCount)}
                      </dd>
                    </div>
                    <div className="logs-bloom-stat">
                      <dt>Probe Indices</dt>
                      <dd>
                        {bloomCheck?.probeIndices && bloomCheck.probeIndices.length > 0 ? (
                          <code>{bloomCheck.probeIndices.join(', ')}</code>
                        ) : (
                          MISSING_TEXT
                        )}
                      </dd>
                    </div>
                  </dl>
                </div>
              ) : (
                <p className="logs-bloom-meta">
                  Not provided by engine: run a check in the Password Test tab to inspect live Bloom
                  bit probes and dictionary match results.
                </p>
              )}
            </div>

            {manifest.provenance && manifest.provenance.length > 0 ? (
              <div className="logs-table-wrap" tabIndex={0} role="region" aria-label="Corpus provenance">
                <table className="logs-table">
                  <thead>
                    <tr>
                      <th scope="col">Corpus Source</th>
                      <th scope="col">Type</th>
                      <th scope="col">Valid Entries</th>
                      <th scope="col">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {manifest.provenance.map((src, idx) => (
                      <tr key={`${idx}-${src.source_id ?? 'source'}`}>
                        <td>
                          <code>{formatEngineField(src.source_id)}</code>
                        </td>
                        <td>{formatEngineField(src.source_type)}</td>
                        <td>{formatEngineField(src.valid_entry_count)}</td>
                        <td>{formatEngineField(src.status_message)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        )}
      </SectionCard>

      <aside className="logs-bloom-note" aria-label="How Bloom filtering works">
        <strong>How it works:</strong> Policy compilation hashes canonical breach entries into a
        static RODATA double-hashed Bloom filter paired with a sorted exact-verification table.
        Passwords probe <em>k</em> Bloom bit positions first and consult the exact table or DSL
        blacklist so Bloom false positives never cause false rejects.
      </aside>

      <RawJsonDrawer data={rawPayload} title="View raw JSON" />
    </div>
  );
}
