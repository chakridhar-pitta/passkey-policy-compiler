'use client';

export interface ErrorStateProps {
  readonly title?: string | undefined;
  readonly message: string;
  readonly onRetry?: (() => void) | undefined;
  readonly retryLabel?: string | undefined;
  readonly className?: string | undefined;
}

export function ErrorState({
  title = 'Unable to load data',
  message,
  onRetry,
  retryLabel = 'Retry',
  className,
}: Readonly<ErrorStateProps>) {
  return (
    <div className={`logs-error${className ? ` ${className}` : ''}`} role="alert">
      <div className="logs-error-copy">
        <strong className="logs-error-title">{title}</strong>{' '}
        <span className="logs-error-message">{message}</span>
      </div>
      {onRetry ? (
        <div className="logs-error-actions">
          <button type="button" className="logs-btn logs-btn-secondary" onClick={onRetry}>
            {retryLabel}
          </button>
        </div>
      ) : null}
    </div>
  );
}
