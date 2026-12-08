'use client';

export interface LoadingSkeletonProps {
  readonly label?: string | undefined;
  readonly rows?: number | undefined;
  readonly className?: string | undefined;
}

export function LoadingSkeleton({
  label = 'Loading telemetry and diagnostics…',
  rows = 4,
  className,
}: Readonly<LoadingSkeletonProps>) {
  const rowCount = Math.max(1, Math.min(rows, 10));

  return (
    <div
      className={`logs-skeleton${className ? ` ${className}` : ''}`}
      role="status"
      aria-busy="true"
      aria-label={label}
    >
      <p className="logs-skeleton-label">{label}</p>
      <div className="logs-skeleton-kpis" aria-hidden="true">
        <div className="logs-skeleton-block logs-skeleton-kpi" />
        <div className="logs-skeleton-block logs-skeleton-kpi" />
        <div className="logs-skeleton-block logs-skeleton-kpi" />
        <div className="logs-skeleton-block logs-skeleton-kpi" />
      </div>
      <div className="logs-skeleton-rows" aria-hidden="true">
        {Array.from({ length: rowCount }, (_, idx) => (
          <div key={idx} className="logs-skeleton-block logs-skeleton-row" />
        ))}
      </div>
    </div>
  );
}
