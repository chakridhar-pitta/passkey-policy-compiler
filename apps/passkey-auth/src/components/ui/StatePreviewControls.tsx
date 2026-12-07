'use client';

import type { UiStateKind } from '@/lib/ui/passkey-states';

interface StateOption {
  kind: UiStateKind;
  label: string;
}

export function StatePreviewControls({
  activeState,
  options,
  onSelect,
}: Readonly<{
  activeState: UiStateKind;
  options: readonly StateOption[];
  onSelect: (next: UiStateKind) => void;
}>) {
  return (
    <div className="card-muted">
      <h3>Preview UI States (Visual Foundation)</h3>
      <p>
        Inspect how this screen handles loading, success, empty, unsupported device, user
        cancellation, and server failure states without calling registration or login APIs.
      </p>
      <div className="state-switcher" role="group" aria-label="Preview UI states">
        {options.map((opt) => (
          <button
            key={opt.kind}
            type="button"
            className="btn btn-secondary btn-sm"
            aria-pressed={activeState === opt.kind}
            onClick={() => onSelect(opt.kind)}
          >
            {opt.label}
          </button>
        ))}
      </div>
    </div>
  );
}
