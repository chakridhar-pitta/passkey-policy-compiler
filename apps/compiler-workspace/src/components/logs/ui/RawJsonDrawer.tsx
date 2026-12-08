'use client';

import { useId, useMemo, useState } from 'react';

export interface RawJsonDrawerProps {
  readonly data: unknown;
  readonly title?: string | undefined;
  readonly defaultOpen?: boolean | undefined;
  readonly className?: string | undefined;
}

export function RawJsonDrawer({
  data,
  title = 'View raw JSON',
  defaultOpen = false,
  className,
}: Readonly<RawJsonDrawerProps>) {
  const panelId = useId();
  const [isOpen, setIsOpen] = useState(defaultOpen);
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'failed'>('idle');

  const formattedJson = useMemo(() => {
    try {
      return JSON.stringify(data, null, 2) ?? 'null';
    } catch {
      return 'Unable to serialize JSON payload.';
    }
  }, [data]);

  async function handleCopy(): Promise<void> {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopyState('failed');
      return;
    }
    try {
      await navigator.clipboard.writeText(formattedJson);
      setCopyState('copied');
      setTimeout(() => setCopyState('idle'), 2000);
    } catch {
      setCopyState('failed');
    }
  }

  return (
    <section className={`logs-drawer${className ? ` ${className}` : ''}`} aria-label={title}>
      <div className="logs-drawer-header">
        <button
          type="button"
          className="logs-drawer-toggle"
          aria-expanded={isOpen}
          aria-controls={panelId}
          onClick={() => setIsOpen((prev) => !prev)}
        >
          <span className="logs-drawer-chevron" aria-hidden="true">
            {isOpen ? '▾' : '▸'}
          </span>
          <span>{title}</span>
        </button>
        <div className="logs-drawer-actions">
          <button
            type="button"
            className="logs-btn logs-btn-secondary logs-btn-sm"
            aria-label="Copy raw JSON to clipboard"
            onClick={() => void handleCopy()}
          >
            {copyState === 'copied'
              ? 'Copied JSON'
              : copyState === 'failed'
                ? 'Copy unavailable'
                : 'Copy JSON'}
          </button>
        </div>
      </div>
      <div id={panelId} className="logs-drawer-body" hidden={!isOpen}>
        <pre className="logs-drawer-pre">
          <code>{formattedJson}</code>
        </pre>
      </div>
    </section>
  );
}
