import Link from 'next/link';

export default function CompilerNotFoundPage() {
  return (
    <main className="workspace-container workspace-main">
      <section className="card" aria-labelledby="not-found-heading">
        <span className="eyebrow">Not Found</span>
        <h1 id="not-found-heading" tabIndex={-1}>
          Workspace resource not found
        </h1>
        <p>
          The requested compiler route or resource does not exist or is unavailable with your
          current permissions.
        </p>
        <div className="actions-row">
          <Link href="/compiler" className="btn btn-primary">
            Return to compiler workspace
          </Link>
        </div>
      </section>
    </main>
  );
}
