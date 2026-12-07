import type { UiStateDescriptor } from '@/lib/ui/passkey-states';

const TONE_SYMBOLS: Record<UiStateDescriptor['tone'], { icon: string; prefix: string }> = {
  info: { icon: 'i', prefix: 'Info' },
  loading: { icon: '…', prefix: 'In progress' },
  success: { icon: '✓', prefix: 'Success' },
  warning: { icon: '!', prefix: 'Notice' },
  error: { icon: '×', prefix: 'Error' },
};

export function StatusBanner({ state }: Readonly<{ state: UiStateDescriptor }>) {
  const symbol = TONE_SYMBOLS[state.tone];
  const isAlert = state.isError || state.tone === 'error';

  return (
    <>
      <div
        role={isAlert ? 'alert' : 'status'}
        aria-live={isAlert ? 'assertive' : 'polite'}
        className={`banner banner-${state.tone}`}
      >
        <span className="banner-icon" aria-hidden="true">
          [{symbol.icon}]
        </span>
        <div>
          <p className="banner-title">
            {symbol.prefix}: {state.title}
          </p>
          <p className="banner-desc">{state.description}</p>
        </div>
      </div>

      {state.kind === 'loading' ? (
        <div className="skeleton-stack" aria-hidden="true">
          <div className="skeleton-bar" />
          <div className="skeleton-bar skeleton-bar-short" />
        </div>
      ) : null}
    </>
  );
}
