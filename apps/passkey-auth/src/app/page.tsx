import Link from 'next/link';
import { PasskeyExplainer } from '@/components/ui/PasskeyExplainer';

export default function HomePage() {
  return (
    <>
      <div className="hero-grid">
        <section className="card">
          <span className="eyebrow">Keyguard Passkey &mdash; Isolated Service</span>
          <h1 id="main-content" tabIndex={-1}>
            Phishing-resistant sign-in without passwords
          </h1>
          <p>
            Welcome to the standalone Passkey Authentication interface. Authenticate with a
            discoverable passkey on your laptop, phone, or hardware security key&mdash;with zero
            passwords, zero SMS/email fallback codes, and zero biometric collection.
          </p>
          <div className="actions-row">
            <Link href="/signin" className="btn btn-primary">
              Use a passkey to sign in
            </Link>
            <Link href="/register" className="btn btn-secondary">
              Create passkey account
            </Link>
            <Link href="/account" className="btn btn-secondary">
              View account layout
            </Link>
          </div>
        </section>

        <PasskeyExplainer />
      </div>

      <div className="card-grid card-grid-3">
        <article className="card">
          <h2>On-device verification</h2>
          <p>
            Touch ID, Face ID, Windows Hello, or your security-key PIN unlocks the credential
            locally. Your biometric data is never sent to or stored by this server.
          </p>
        </article>

        <article className="card">
          <h2>Exact origin protection</h2>
          <p>
            Every WebAuthn prompt binds to <code>AUTH_ORIGIN</code> and <code>AUTH_RP_ID</code>,
            blocking look-alike phishing domains automatically.
          </p>
        </article>

        <article className="card">
          <h2>Opaque server sessions</h2>
          <p>
            Authenticated state uses hashed opaque server sessions stored in PostgreSQL and{' '}
            <code>HttpOnly</code> cookies&mdash;never <code>localStorage</code> JWTs.
          </p>
        </article>
      </div>
    </>
  );
}
