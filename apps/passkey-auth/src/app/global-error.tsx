'use client';

export default function GlobalErrorBoundary({
  error,
  reset,
}: Readonly<{
  error: Error & { digest?: string };
  reset: () => void;
}>) {
  return (
    <html lang="en">
      <body>
        <main className="app-container app-main">
          <section className="card" role="alert">
            <span className="eyebrow">Service Error</span>
            <h1>Unable to load Keyguard Passkey</h1>
            <p>
              An unexpected error interrupted this request. Please retry or return to the sign-in
              page.
            </p>
            {error.digest ? (
              <p className="hint">
                Reference digest: <code>{error.digest}</code>
              </p>
            ) : null}
            <div className="actions-row">
              <button type="button" className="btn btn-primary" onClick={() => reset()}>
                Retry request
              </button>
            </div>
          </section>
        </main>
      </body>
    </html>
  );
}
