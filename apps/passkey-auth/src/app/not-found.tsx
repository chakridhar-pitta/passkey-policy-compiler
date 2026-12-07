import Link from 'next/link';

export default function NotFoundPage() {
  return (
    <section className="card">
      <span className="eyebrow">404</span>
      <h1 id="main-content" tabIndex={-1}>
        Page not found
      </h1>
      <p>The requested passkey authentication route does not exist.</p>
      <div className="actions-row">
        <Link href="/" className="btn btn-primary">
          Go to overview
        </Link>
        <Link href="/signin" className="btn btn-secondary">
          Sign in with passkey
        </Link>
      </div>
    </section>
  );
}
