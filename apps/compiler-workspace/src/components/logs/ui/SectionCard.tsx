'use client';

import type { ReactNode } from 'react';

export interface SectionCardProps {
  readonly title: string;
  readonly subtitle?: string | undefined;
  readonly actions?: ReactNode | undefined;
  readonly headingLevel?: 2 | 3 | 4 | undefined;
  readonly className?: string | undefined;
  readonly children: ReactNode;
}

export function SectionCard({
  title,
  subtitle,
  actions,
  headingLevel = 3,
  className,
  children,
}: Readonly<SectionCardProps>) {
  const HeadingTag = headingLevel === 2 ? 'h2' : headingLevel === 4 ? 'h4' : 'h3';

  return (
    <section className={`logs-card${className ? ` ${className}` : ''}`}>
      <header className="logs-card-header">
        <div className="logs-card-heading">
          <HeadingTag className="logs-card-title">{title}</HeadingTag>
          {subtitle ? <p className="logs-card-subtitle">{subtitle}</p> : null}
        </div>
        {actions ? <div className="logs-card-actions">{actions}</div> : null}
      </header>
      <div className="logs-card-body">{children}</div>
    </section>
  );
}
