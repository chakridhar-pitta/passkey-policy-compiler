import { PASSKEY_PRIVACY_GUARANTEE, USE_A_PASSKEY_STEPS } from '@/lib/ui/passkey-states';

export function PasskeyExplainer() {
  return (
    <section className="card">
      <h2>How &ldquo;Use a passkey&rdquo; works</h2>
      <p>
        A passkey replaces passwords and SMS/email codes with a hardware-backed cryptographic key on
        your phone, laptop, or security key.
      </p>
      <ol>
        {USE_A_PASSKEY_STEPS.map((step) => (
          <li key={step.title}>
            <strong>{step.title}:</strong> {step.detail}
          </li>
        ))}
      </ol>
      <div className="card-muted explainer-note">
        <p>
          <strong>Privacy notice:</strong> {PASSKEY_PRIVACY_GUARANTEE}
        </p>
      </div>
    </section>
  );
}
