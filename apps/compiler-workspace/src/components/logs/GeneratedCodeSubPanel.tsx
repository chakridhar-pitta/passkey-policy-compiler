'use client';

import { useMemo, useState } from 'react';
import type { ValidatorStagePayload } from '@/lib/compiler/pipeline-client';
import type { StageSlotState } from '../LogsStageViewers';
import { formatCodeByteSize, tokenizeCodeLines } from './code-tokenizer';
import {
  EmptyState,
  ErrorState,
  KpiTile,
  LoadingSkeleton,
  SectionCard,
  StatusBadge,
} from './ui';

export interface GeneratedCodeSubPanelProps {
  readonly selectedRunId: string | null;
  readonly validatorState: StageSlotState<ValidatorStagePayload>;
  readonly codeState: StageSlotState<{ readonly code: string; readonly sha256Hex: string | null }>;
  readonly onRetryValidator: () => void;
  readonly onLoadCode: (artifactId: string) => void;
  readonly onDownloadArtifact: (artifactId: string) => void;
  readonly exportBusy: boolean;
}

interface GeneratedFileEntry {
  readonly id: 'cpp' | 'manifest';
  readonly filename: string;
  readonly language: 'cpp' | 'json';
  readonly languageLabel: string;
  readonly sizeBytes: number | null;
  readonly content: string | null;
}

const CODE_LINE_PREVIEW_LIMIT = 400;

function utf8ByteLength(text: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text).length;
  }
  return text.length;
}

export function GeneratedCodeSubPanel({
  selectedRunId,
  validatorState,
  codeState,
  onRetryValidator,
  onLoadCode,
  onDownloadArtifact,
  exportBusy,
}: Readonly<GeneratedCodeSubPanelProps>) {
  const [selectedFileId, setSelectedFileId] = useState<'cpp' | 'manifest'>('cpp');
  const [wrapLines, setWrapLines] = useState(false);
  const [showAllLines, setShowAllLines] = useState(false);
  const [copied, setCopied] = useState<'idle' | 'copied' | 'failed'>('idle');

  const validator = validatorState.data;
  const artifactId = validator?.artifactId;

  const files = useMemo<readonly GeneratedFileEntry[]>(() => {
    if (!validator) return [];
    const list: GeneratedFileEntry[] = [];

    if (artifactId || codeState.data) {
      const cppContent = codeState.data?.code ?? null;
      const cppSize =
        typeof validator.cppSizeBytes === 'number'
          ? validator.cppSizeBytes
          : cppContent !== null
            ? utf8ByteLength(cppContent)
            : null;
      list.push({
        id: 'cpp',
        filename: 'validator.cpp',
        language: 'cpp',
        languageLabel: 'C++17',
        sizeBytes: cppSize,
        content: cppContent,
      });
    }

    if (validator.bloomManifest && typeof validator.bloomManifest === 'object') {
      const manifestJson = JSON.stringify(validator.bloomManifest, null, 2);
      list.push({
        id: 'manifest',
        filename: 'generated_bloom_manifest.json',
        language: 'json',
        languageLabel: 'JSON',
        sizeBytes: utf8ByteLength(manifestJson),
        content: manifestJson,
      });
    }

    return list;
  }, [validator, artifactId, codeState.data]);

  const activeFile = useMemo(
    () => files.find((f) => f.id === selectedFileId) ?? files[0] ?? null,
    [files, selectedFileId],
  );

  const allLines = useMemo(
    () => (activeFile?.content !== null && activeFile?.content !== undefined ? activeFile.content.split('\n') : []),
    [activeFile],
  );

  const hasMoreLines = allLines.length > CODE_LINE_PREVIEW_LIMIT;
  const visibleLines =
    hasMoreLines && !showAllLines ? allLines.slice(0, CODE_LINE_PREVIEW_LIMIT) : allLines;

  const tokenizedLines = useMemo(
    () =>
      activeFile && visibleLines.length > 0
        ? tokenizeCodeLines(visibleLines, activeFile.language)
        : [],
    [activeFile, visibleLines],
  );

  if (!selectedRunId) {
    return (
      <div className="logs-kit">
        <EmptyState
          title="No pipeline run selected"
          description="No pipeline run selected yet. Compile a policy in the Compiler tab or choose a saved run above to load Generated Code."
        />
      </div>
    );
  }

  if (validatorState.status === 'idle' || validatorState.status === 'loading') {
    return (
      <div className="logs-kit">
        <LoadingSkeleton label={`Loading Generated Code metadata for run ${selectedRunId}…`} rows={4} />
      </div>
    );
  }

  if (validatorState.status === 'unavailable') {
    return (
      <div className="logs-kit">
        <EmptyState
          title="Generated Code Unavailable"
          description={validatorState.message ?? 'Not provided by engine'}
        />
      </div>
    );
  }

  if (validatorState.status === 'error') {
    return (
      <div className="logs-kit">
        <ErrorState
          title="Unable to load Generated Code:"
          message={validatorState.message ?? 'Unexpected server error.'}
          onRetry={onRetryValidator}
        />
      </div>
    );
  }

  if (!validator) {
    return (
      <div className="logs-kit">
        <EmptyState title="Generated Code Unavailable" description="Not provided by engine" />
      </div>
    );
  }

  const decision = validator.decision ?? (validator.ok ? 'PROCEED' : 'BLOCK');
  const sha256Hex = validator.sha256Hex ?? codeState.data?.sha256Hex ?? null;
  const totalBytes = files.reduce<number | null>((acc, f) => {
    if (f.sizeBytes === null) return acc;
    return (acc ?? 0) + f.sizeBytes;
  }, null);

  async function handleCopy(text: string): Promise<void> {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopied('failed');
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      setCopied('copied');
      setTimeout(() => setCopied('idle'), 2000);
    } catch {
      setCopied('failed');
    }
  }

  return (
    <div className="logs-kit">
      <div className="logs-kpi-grid" role="region" aria-label="Generated code summary">
        <KpiTile
          label="Generated Files"
          value={String(files.length)}
          hint={
            files.length > 0
              ? files.map((f) => f.languageLabel).join(' + ')
              : 'Not provided by engine'
          }
          accent="info"
        />
        <KpiTile
          label="Total Size"
          value={formatCodeByteSize(totalBytes)}
          hint={artifactId ? `Artifact ${artifactId.slice(0, 8)}…` : 'No persisted artifact'}
          accent="default"
        />
        <KpiTile
          label="Codegen Decision"
          value={decision}
          status={decision}
          hint="Security Gate #2"
          accent={validator.ok === false ? 'danger' : 'success'}
        />
        <KpiTile
          label="SHA-256 Digest"
          value={sha256Hex ? `${sha256Hex.slice(0, 12)}…` : 'Not provided by engine'}
          hint={sha256Hex ? 'Verified artifact hash' : 'Hash unavailable'}
          accent="default"
        />
      </div>

      {files.length === 0 || !activeFile ? (
        <EmptyState
          title="Validator Source Unavailable"
          description="Not provided by engine (no persisted C++ validator artifact is attached to this run)."
        />
      ) : (
        <SectionCard
          title="Generated Validator Source"
          subtitle="Read-only hardened artifact preview with light syntax highlighting"
          actions={
            <div className="logs-segmented" role="tablist" aria-label="Generated files">
              {files.map((file) => {
                const isSelected = file.id === activeFile.id;
                return (
                  <button
                    key={file.id}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    className={`logs-chip${isSelected ? ' logs-chip-active' : ''}`}
                    onClick={() => {
                      setSelectedFileId(file.id);
                      setShowAllLines(false);
                      setCopied('idle');
                    }}
                  >
                    {file.filename} ({file.languageLabel})
                  </button>
                );
              })}
            </div>
          }
        >
          {activeFile.id === 'cpp' && artifactId && (codeState.status === 'idle' || codeState.status === 'loading') ? (
            <LoadingSkeleton
              label="Loading generated C++ validator source via step-up artifact endpoint…"
              rows={5}
            />
          ) : activeFile.id === 'cpp' && artifactId && codeState.status === 'unavailable' ? (
            <div className="logs-code-stepup">
              <EmptyState
                title="Validator Source Unavailable"
                description={codeState.message ?? 'Not provided by engine'}
                action={
                  <div className="logs-ast-actions">
                    {codeState.code === 'STEP_UP_REQUIRED' ? (
                      <a href="/auth/account" className="logs-btn logs-btn-primary">
                        Verify passkey on Account security
                      </a>
                    ) : null}
                    <button
                      type="button"
                      className="logs-btn logs-btn-secondary"
                      onClick={() => onLoadCode(artifactId)}
                    >
                      Retry preview
                    </button>
                  </div>
                }
              />
            </div>
          ) : activeFile.id === 'cpp' && artifactId && codeState.status === 'error' ? (
            <ErrorState
              title="Failed to load generated C++ source:"
              message={codeState.message ?? 'Unexpected server error.'}
              onRetry={() => onLoadCode(artifactId)}
            />
          ) : activeFile.content !== null ? (
            <div className="logs-card-body">
              <div className="logs-code-toolbar">
                <div className="logs-code-meta">
                  <code>{activeFile.filename}</code>
                  <StatusBadge status="INFO" label={activeFile.languageLabel} tone="info" />
                  <span className="logs-code-stat">
                    {formatCodeByteSize(activeFile.sizeBytes)}
                  </span>
                  <span className="logs-code-stat">
                    {allLines.length.toLocaleString()} lines
                  </span>
                </div>

                <div className="logs-ast-actions">
                  <label className="logs-token-checkbox">
                    <input
                      type="checkbox"
                      checked={wrapLines}
                      onChange={(e) => setWrapLines(e.target.checked)}
                    />
                    <span>Wrap lines</span>
                  </label>
                  <button
                    type="button"
                    className="logs-btn logs-btn-secondary logs-btn-sm"
                    onClick={() => void handleCopy(activeFile.content!)}
                  >
                    {copied === 'copied'
                      ? 'Copied'
                      : copied === 'failed'
                        ? 'Copy failed'
                        : 'Copy code'}
                  </button>
                  {artifactId ? (
                    <button
                      type="button"
                      className="logs-btn logs-btn-secondary logs-btn-sm"
                      disabled={exportBusy}
                      onClick={() => onDownloadArtifact(artifactId)}
                    >
                      Download C++ validator
                    </button>
                  ) : null}
                </div>
              </div>

              <div
                className={`logs-code-block-wrap${wrapLines ? ' logs-code-wrapped' : ''}`}
                tabIndex={0}
                role="region"
                aria-label={`${activeFile.filename} source viewer`}
              >
                <table className="logs-code-table">
                  <tbody>
                    {tokenizedLines.map((lineTokens, lineIdx) => (
                      <tr key={lineIdx} className="logs-code-row">
                        <td className="logs-code-gutter" aria-hidden="true">
                          {lineIdx + 1}
                        </td>
                        <td className="logs-code-line">
                          {lineTokens.length === 0 ? (
                            ' '
                          ) : (
                            lineTokens.map((tok, tokIdx) => (
                              <span key={tokIdx} className={`logs-tok-${tok.kind}`}>
                                {tok.text}
                              </span>
                            ))
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {hasMoreLines ? (
                <div className="logs-code-footer">
                  <span className="logs-ast-status-line">
                    {showAllLines
                      ? `Showing all ${allLines.length.toLocaleString()} lines.`
                      : `Showing first ${CODE_LINE_PREVIEW_LIMIT} of ${allLines.length.toLocaleString()} lines (Copy and Download include the full file).`}
                  </span>
                  <button
                    type="button"
                    className="logs-btn logs-btn-secondary logs-btn-sm"
                    onClick={() => setShowAllLines((prev) => !prev)}
                  >
                    {showAllLines
                      ? `Show first ${CODE_LINE_PREVIEW_LIMIT} lines`
                      : `Show all (${allLines.length.toLocaleString()} lines)`}
                  </button>
                </div>
              ) : null}
            </div>
          ) : (
            <EmptyState title="Validator Source Unavailable" description="Not provided by engine" />
          )}
        </SectionCard>
      )}
    </div>
  );
}
