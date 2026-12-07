'use client';

export default function CompilerGlobalError({
  error,
  reset,
}: Readonly<{
  error: Error & { digest?: string };
  reset: () => void;
}>) {
  return (
    <html lang="en">
      <body>
        <main className="workspace-container workspace-main">
          <section className="card" role="alert">
            <span className="eyebrow">Service Error</span>
            <h1>Compiler Workspace Unavailable</h1>
            <p>An unexpected server error interrupted this view.</p>
            {error.digest ? (
              <p className="hint">
                Digest: <code>{error.digest}</code>
              </p>
            ) : null}
            <div className="actions-row">
              <button type="button" className="btn btn-primary" onClick={() => reset()}>
                Retry
              </button>
            </div>
          </section>
        </main>
      </body>
    </html>
  );
}
