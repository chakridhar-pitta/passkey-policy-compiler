'use client';

import {
  browserSupportsWebAuthn,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
} from '@simplewebauthn/browser';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useRef, useState } from 'react';
import { StatusBanner } from '@/components/ui/StatusBanner';
import {
  classifyBrowserCeremonyError,
  describePasskeyUiState,
  extractSafeErrorMessage,
  PASSKEY_PRIVACY_GUARANTEE,
  type UiStateKind,
} from '@/lib/ui/passkey-states';

interface RedeemOptionsResponse {
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}

export function RecoverAccountView() {
  const router = useRouter();
  const inFlightRef = useRef(false);

  const [email, setEmail] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [friendlyName, setFriendlyName] = useState('');
  const [uiState, setUiState] = useState<UiStateKind>('idle');
  const [statusDetail, setStatusDetail] = useState<string | undefined>(undefined);

  async function handleRecoverSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (inFlightRef.current) {
      return;
    }

    setStatusDetail(undefined);

    if (!browserSupportsWebAuthn()) {
      setUiState('unsupported');
      return;
    }

    inFlightRef.current = true;
    setUiState('loading');

    try {
      const optionsRes = await fetch('/api/recovery/redeem/options', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim(),
          recoveryCode: recoveryCode.trim(),
        }),
      });

      if (!optionsRes.ok) {
        const errPayload = (await optionsRes.json().catch(() => null)) as unknown;
        setStatusDetail(
          extractSafeErrorMessage(
            errPayload,
            'The email address or recovery code could not be verified.',
          ),
        );
        setUiState('server_error');
        return;
      }

      const { challengeId, options } = (await optionsRes.json()) as RedeemOptionsResponse;
      const attestation = await startRegistration({ optionsJSON: options });

      const verifyRes = await fetch('/api/recovery/redeem/verify', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId,
          response: attestation,
          ...(friendlyName.trim() ? { friendlyName: friendlyName.trim() } : {}),
        }),
      });

      if (!verifyRes.ok) {
        const errPayload = (await verifyRes.json().catch(() => null)) as unknown;
        setStatusDetail(
          extractSafeErrorMessage(errPayload, 'Account recovery could not be completed.'),
        );
        setUiState(verifyRes.status === 409 ? 'duplicate' : 'server_error');
        return;
      }

      const sessionRes = await fetch('/api/auth/session', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });

      if (!sessionRes.ok) {
        setStatusDetail('Your recovered session could not be confirmed.');
        setUiState('server_error');
        return;
      }

      setUiState('success');
      router.push('/account');
      router.refresh();
    } catch (error) {
      setUiState(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  const descriptor = describePasskeyUiState(uiState, 'recover', statusDetail);
  const isBusy = uiState === 'loading';

  return (
    <div className="hero-grid">
      <section className="card">
        <span className="eyebrow">One-Time Recovery Code</span>
        <h1 id="main-content" tabIndex={-1}>
          Recover access &amp; enroll a new passkey
        </h1>
        <p>
          Enter your account email and a one-time recovery code you saved previously. Redeeming a
          code immediately consumes it, revokes all prior sessions, and requires enrolling a new
          passkey before restoring access.
        </p>

        <form onSubmit={(e) => void handleRecoverSubmit(e)}>
          <div className="field">
            <label htmlFor="recover-email">Account email address</label>
            <input
              id="recover-email"
              name="email"
              type="email"
              autoComplete="email"
              required
              disabled={isBusy}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="recover-code">One-time recovery code</label>
            <input
              id="recover-code"
              name="recoveryCode"
              type="text"
              autoComplete="off"
              spellCheck={false}
              required
              minLength={16}
              maxLength={64}
              placeholder="XXXXX-XXXXX-XXXXX-XXXXX"
              disabled={isBusy}
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="recover-passkey-name">New passkey label (optional)</label>
            <input
              id="recover-passkey-name"
              name="friendlyName"
              type="text"
              maxLength={64}
              placeholder="e.g., Replacement Laptop Passkey"
              disabled={isBusy}
              value={friendlyName}
              onChange={(e) => setFriendlyName(e.target.value)}
            />
          </div>

          <div className="actions-row">
            <button type="submit" className="btn btn-primary" disabled={isBusy} aria-busy={isBusy}>
              {isBusy ? 'Enrolling replacement passkey…' : 'Verify code & enroll new passkey'}
            </button>
            <Link href="/signin" className="btn btn-secondary">
              Back to sign in
            </Link>
          </div>
        </form>

        {uiState !== 'idle' ? <StatusBanner state={descriptor} /> : null}
      </section>

      <aside className="card">
        <h2>Strict Recovery Policy</h2>
        <ul>
          <li>
            <strong>No weak fallbacks:</strong> Email magic links, SMS codes, passwords, security
            questions, and support-agent resets are never supported.
          </li>
          <li>
            <strong>Single-use &amp; rate-limited:</strong> Each code works once and excessive
            failed attempts are blocked automatically.
          </li>
          <li>
            <strong>Immediate passkey enrollment:</strong> Your recovery completes only when a new
            user-verified passkey is stored on your hardware.
          </li>
        </ul>
        <p className="card-muted mt-4">{PASSKEY_PRIVACY_GUARANTEE}</p>
      </aside>
    </div>
  );
}
