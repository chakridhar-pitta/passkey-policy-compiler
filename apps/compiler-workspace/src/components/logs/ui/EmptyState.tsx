'use client';

import type { ReactNode } from 'react';

export interface EmptyStateProps {
  readonly title: string;
  readonly description: string;
  readonly action?: ReactNode | undefined;
  readonly className?: string | undefined;
}

export function EmptyState({
  title,
  description,
  action,
  className,
}: Readonly<EmptyStateProps>) {
  return (
    <div className={`logs-empty${className ? ` ${className}` : ''}`}>
      <h3 className="logs-empty-title">{title}</h3>
      <p className="logs-empty-description">{description}</p>
      {action ? <div className="logs-empty-action">{action}</div> : null}
    </div>
  );
}
