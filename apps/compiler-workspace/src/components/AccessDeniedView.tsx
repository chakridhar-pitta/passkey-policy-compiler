import Link from 'next/link';

export interface AccessDeniedViewProps {
  reason?: string;
}

export function AccessDeniedView({ reason }: Readonly<AccessDeniedViewProps>) {
  return (
    <main className="workspace-container workspace-main">
      <section className="card banner-error" role="alert">
        <span className="eyebrow">403 Forbidden</span>
        <h1 id="main-content" tabIndex={-1}>
          Access denied
        </h1>
        <p>
          {reason ??
            'You do not have permission to access this protected compiler resource or administrative route.'}
        </p>
        <div className="actions-row">
          <Link href="/compiler" className="btn btn-primary">
            Back to compiler workspace
          </Link>
          <a href="/auth/account" className="btn btn-secondary">
            Manage account security
          </a>
        </div>
      </section>
    </main>
  );
}
