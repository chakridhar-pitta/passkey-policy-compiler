'use client';

import {
  browserSupportsWebAuthn,
  startAuthentication,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useRef, useState } from 'react';
import { PasskeyExplainer } from '@/components/ui/PasskeyExplainer';
import { StatusBanner } from '@/components/ui/StatusBanner';
import {
  classifyBrowserCeremonyError,
  describePasskeyUiState,
  extractSafeErrorMessage,
  type UiStateKind,
} from '@/lib/ui/passkey-states';

interface LoginOptionsApiResponse {
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

interface SessionCheckResponse {
  authenticated?: boolean;
}

function sanitizePostSignInReturnTo(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (
    !trimmed.startsWith('/compiler') ||
    trimmed.startsWith('//') ||
    trimmed.includes('\\') ||
    trimmed.includes('@') ||
    /[\u0000-\u0020\u007f]/.test(trimmed)
  ) {
    return null;
  }
  if (
    trimmed === '/compiler' ||
    trimmed.startsWith('/compiler/') ||
    trimmed.startsWith('/compiler?')
  ) {
    return trimmed;
  }
  return null;
}

export function SignInView() {
  const router = useRouter();
  const inFlightRef = useRef(false);
  const [uiState, setUiState] = useState<UiStateKind>('idle');
  const [statusDetail, setStatusDetail] = useState<string | undefined>(undefined);

  async function handleUsePasskeyClick(): Promise<void> {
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
      const optionsRes = await fetch('/api/auth/login/options', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });

      if (!optionsRes.ok) {
        const errPayload = (await optionsRes.json().catch(() => null)) as unknown;
        setStatusDetail(
          extractSafeErrorMessage(errPayload, 'Unable to start passkey sign-in right now.'),
        );
        setUiState('server_error');
        return;
      }

      const { challengeId, options } = (await optionsRes.json()) as LoginOptionsApiResponse;
      const assertion = await startAuthentication({ optionsJSON: options });

      const verifyRes = await fetch('/api/auth/login/verify', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId, response: assertion }),
      });

      if (!verifyRes.ok) {
        const errPayload = (await verifyRes.json().catch(() => null)) as unknown;
        setStatusDetail(
          extractSafeErrorMessage(errPayload, 'Sign-in could not be verified. Please try again.'),
        );
        setUiState('server_error');
        return;
      }

      // Confirm opaque server-side session before redirecting to protected routes.
      const sessionRes = await fetch('/api/auth/session', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });

      if (!sessionRes.ok) {
        setStatusDetail('Your session could not be confirmed on the server. Please try again.');
        setUiState('server_error');
        return;
      }

      const sessionJson = (await sessionRes.json()) as SessionCheckResponse;
      if (!sessionJson.authenticated) {
        setStatusDetail('Your session could not be confirmed on the server. Please try again.');
        setUiState('server_error');
        return;
      }

      setUiState('success');
      const params = new URLSearchParams(window.location.search);
      const compilerTarget = sanitizePostSignInReturnTo(params.get('returnTo'));
      if (compilerTarget) {
        window.location.assign(compilerTarget);
      } else {
        router.push('/account');
        router.refresh();
      }
    } catch (error) {
      setUiState(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  const descriptor = describePasskeyUiState(uiState, 'signin', statusDetail);
  const isLoading = uiState === 'loading';

  return (
    <div className="hero-grid">
      <section className="card">
        <span className="eyebrow">Usernameless Passwordless Sign-In</span>
        <h1 id="main-content" tabIndex={-1}>
          Sign in with a passkey
        </h1>
        <p>
          Choose <strong>Use a passkey</strong> below to sign in without typing a password or
          waiting for an SMS or email code. Your device selects your account automatically.
        </p>

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-primary"
            disabled={isLoading}
            aria-busy={isLoading}
            onClick={() => void handleUsePasskeyClick()}
          >
            {isLoading ? 'Verifying passkey…' : 'Use a passkey'}
          </button>
          <Link href="/register" className="btn btn-secondary">
            Create an account
          </Link>
          <Link href="/recover" className="btn btn-secondary">
            Use recovery code
          </Link>
        </div>

        {uiState !== 'idle' ? <StatusBanner state={descriptor} /> : null}

        <div className="card-muted explainer-note">
          <h3>Troubleshooting outcomes clearly</h3>
          <ul>
            <li>
              <strong>Unsupported device:</strong> Your browser lacks WebAuthn support. Upgrade your
              browser or use a supported device.
            </li>
            <li>
              <strong>User cancelled or timed out:</strong> You dismissed or timed out the device
              prompt. Nothing was sent to the server; try again anytime.
            </li>
            <li>
              <strong>Server failure:</strong> Your device succeeded, but the verification service
              could not finish the request right now.
            </li>
          </ul>
        </div>
      </section>

      <div className="stack-lg">
        <PasskeyExplainer />
      </div>
    </div>
  );
}
