'use client';

export type StatusTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

const SUCCESS_STATUSES = new Set([
  'ACCEPT',
  'PASS',
  'PASSED',
  'VERIFIED',
  'SUCCESS',
  'CLEAN_POLICY',
  'GATE_PASSED',
  'APPROVE',
  'PROCEED',
  'ALLOW',
  'FILTER_SYNTHESIZED',
  'COMPILED',
  'SAFE',
]);

const DANGER_STATUSES = new Set([
  'REJECT',
  'FAIL',
  'FAILED',
  'BLOCK',
  'BLOCKED',
  'HALTED',
  'ATTACK_BLOCKED',
  'ERROR',
  'CRITICAL',
  'HIGH',
]);

const WARNING_STATUSES = new Set([
  'NEEDS_HUMAN',
  'HITL',
  'DISCREPANCY',
  'WARN',
  'WARNING',
  'PARTIAL',
  'MEDIUM',
]);

const INFO_STATUSES = new Set([
  'OPTIMIZE',
  'TESTS_PREPARED',
  'OBSERVED',
  'INFO',
  'RUNNING',
  'LOW',
]);

export function resolveStatusTone(status: string): StatusTone {
  const normalized = status.trim().toUpperCase();
  if (SUCCESS_STATUSES.has(normalized)) {
    return 'success';
  }
  if (DANGER_STATUSES.has(normalized)) {
    return 'danger';
  }
  if (WARNING_STATUSES.has(normalized)) {
    return 'warning';
  }
  if (INFO_STATUSES.has(normalized)) {
    return 'info';
  }
  return 'neutral';
}

export interface StatusBadgeProps {
  readonly status: string;
  readonly label?: string | undefined;
  readonly tone?: StatusTone | undefined;
  readonly ariaLabel?: string | undefined;
  readonly className?: string | undefined;
}

export function StatusBadge({
  status,
  label,
  tone,
  ariaLabel,
  className,
}: Readonly<StatusBadgeProps>) {
  const resolvedTone = tone ?? resolveStatusTone(status);
  const displayText = label ?? status;

  return (
    <span
      className={`logs-badge logs-badge-${resolvedTone}${className ? ` ${className}` : ''}`}
      {...(ariaLabel ? { 'aria-label': ariaLabel } : {})}
    >
      <span className="logs-badge-dot" aria-hidden="true" />
      <span className="logs-badge-text">{displayText}</span>
    </span>
  );
}
