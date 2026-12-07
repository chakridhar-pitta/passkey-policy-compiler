'use client';

import Link from 'next/link';

export default function CompilerErrorBoundary({
  error,
  reset,
}: Readonly<{
  error: Error & { digest?: string };
  reset: () => void;
}>) {
  return (
    <main className="workspace-container workspace-main">
      <section className="card" role="alert">
        <span className="eyebrow">Workspace Error</span>
        <h1 id="main-content" tabIndex={-1}>
          Unable to complete compiler request
        </h1>
        <p>An unexpected error occurred. No secrets, tokens, or policy contents were exposed.</p>
        {error.digest ? (
          <p className="hint">
            Digest: <code>{error.digest}</code>
          </p>
        ) : null}
        <div className="actions-row">
          <button type="button" className="btn btn-primary" onClick={() => reset()}>
            Try again
          </button>
          <Link href="/compiler" className="btn btn-secondary">
            Return to compiler
          </Link>
        </div>
      </section>
    </main>
  );
}
