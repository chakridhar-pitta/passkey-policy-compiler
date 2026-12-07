'use client';

import Link from 'next/link';
import { useEffect } from 'react';

export default function AppErrorBoundary({
  error,
  reset,
}: Readonly<{
  error: Error & { digest?: string };
  reset: () => void;
}>) {
  useEffect(() => {
    // Emit only an opaque digest on client errors; never render stack traces or internals.
    if (error.digest) {
      console.error('Route boundary caught an error', { digest: error.digest });
    }
  }, [error]);

  return (
    <section className="card" role="alert">
      <span className="eyebrow">Application Error</span>
      <h1 id="main-content" tabIndex={-1}>
        Something went wrong
      </h1>
      <p>
        We could not display this page right now. No passkey secrets or internal error details were
        exposed.
      </p>
      {error.digest ? (
        <p className="hint">
          Reference digest: <code>{error.digest}</code>
        </p>
      ) : null}
      <div className="actions-row">
        <button type="button" className="btn btn-primary" onClick={() => reset()}>
          Try again
        </button>
        <Link href="/signin" className="btn btn-secondary">
          Return to sign in
        </Link>
      </div>
    </section>
  );
}
