'use client';

import type { ReactNode } from 'react';
import { StatusBadge, type StatusTone } from './StatusBadge';

export interface KpiTileProps {
  readonly label: string;
  readonly value: ReactNode;
  readonly hint?: string | undefined;
  readonly status?: string | undefined;
  readonly statusTone?: StatusTone | undefined;
  readonly accent?: 'default' | 'info' | 'success' | 'warning' | 'danger' | undefined;
  readonly className?: string | undefined;
}

export function KpiTile({
  label,
  value,
  hint,
  status,
  statusTone,
  accent = 'default',
  className,
}: Readonly<KpiTileProps>) {
  return (
    <div className={`logs-kpi logs-kpi-${accent}${className ? ` ${className}` : ''}`}>
      <div className="logs-kpi-label">{label}</div>
      <div className="logs-kpi-value-row">
        <div className="logs-kpi-value">{value}</div>
        {status ? <StatusBadge status={status} tone={statusTone} /> : null}
      </div>
      {hint ? <div className="logs-kpi-hint">{hint}</div> : null}
    </div>
  );
}
