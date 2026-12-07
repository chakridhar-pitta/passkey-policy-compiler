'use client';

import {
  browserSupportsWebAuthn,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
} from '@simplewebauthn/browser';
import Link from 'next/link';
import { useId, useRef, useState, type FormEvent } from 'react';
import { PasskeyExplainer } from '@/components/ui/PasskeyExplainer';
import { StatusBanner } from '@/components/ui/StatusBanner';
import {
  classifyBrowserCeremonyError,
  describePasskeyUiState,
  extractSafeErrorMessage,
  type UiStateKind,
} from '@/lib/ui/passkey-states';

interface FieldErrors {
  email?: string | undefined;
  displayName?: string | undefined;
  friendlyName?: string | undefined;
}

interface RegisterOptionsApiResponse {
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}

interface RegisterVerifySuccessResponse {
  registered: boolean;
  user: {
    id: string;
    email: string;
    displayName: string;
  };
  credential: {
    friendlyName: string;
    deviceType: string;
  };
}

function validateEmail(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Enter your email address.';
  }
  if (trimmed.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    return 'Enter a valid email address, such as name@example.com.';
  }
  return undefined;
}

function validateDisplayName(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Enter a display name.';
  }
  if (trimmed.length > 64) {
    return 'Display name must be 64 characters or fewer.';
  }
  return undefined;
}

function validateFriendlyName(raw: string): string | undefined {
  if (raw.trim().length > 64) {
    return 'Passkey label must be 64 characters or fewer.';
  }
  return undefined;
}

export function CreateAccountView() {
  const formHeadingId = useId();
  const emailId = useId();
  const emailHintId = useId();
  const emailErrorId = useId();
  const displayNameId = useId();
  const displayNameHintId = useId();
  const displayNameErrorId = useId();
  const friendlyNameId = useId();
  const friendlyNameHintId = useId();
  const friendlyNameErrorId = useId();

  const emailRef = useRef<HTMLInputElement>(null);
  const displayNameRef = useRef<HTMLInputElement>(null);
  const friendlyNameRef = useRef<HTMLInputElement>(null);
  const inFlightRef = useRef(false);

  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [friendlyName, setFriendlyName] = useState('');
  const [touched, setTouched] = useState({ email: false, displayName: false });
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [uiState, setUiState] = useState<UiStateKind>('idle');
  const [statusDetail, setStatusDetail] = useState<string | undefined>(undefined);
  const [registeredSummary, setRegisteredSummary] = useState<RegisterVerifySuccessResponse | null>(
    null,
  );

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (inFlightRef.current) {
      return;
    }

    setStatusDetail(undefined);
    setRegisteredSummary(null);

    const nextErrors: FieldErrors = {};
    const emailErr = validateEmail(email);
    const displayErr = validateDisplayName(displayName);
    const friendlyErr = validateFriendlyName(friendlyName);

    if (emailErr) nextErrors.email = emailErr;
    if (displayErr) nextErrors.displayName = displayErr;
    if (friendlyErr) nextErrors.friendlyName = friendlyErr;

    setFieldErrors(nextErrors);
    setTouched({ email: true, displayName: true });

    if (emailErr) {
      emailRef.current?.focus();
      return;
    }
    if (displayErr) {
      displayNameRef.current?.focus();
      return;
    }
    if (friendlyErr) {
      friendlyNameRef.current?.focus();
      return;
    }

    if (!browserSupportsWebAuthn()) {
      setUiState('unsupported');
      return;
    }

    inFlightRef.current = true;
    setUiState('loading');

    try {
      const optionsRes = await fetch('/api/auth/register/options', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim().toLowerCase(),
          displayName: displayName.trim(),
        }),
      });

      if (!optionsRes.ok) {
        const errPayload = (await optionsRes.json().catch(() => null)) as unknown;
        setStatusDetail(
          extractSafeErrorMessage(
            errPayload,
            'Unable to start passkey registration. Please try again.',
          ),
        );
        setUiState('server_error');
        return;
      }

      const { challengeId, options } = (await optionsRes.json()) as RegisterOptionsApiResponse;
      const attestation = await startRegistration({ optionsJSON: options });

      const verifyRes = await fetch('/api/auth/register/verify', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId,
          ...(friendlyName.trim() ? { friendlyName: friendlyName.trim() } : {}),
          response: attestation,
        }),
      });

      if (!verifyRes.ok) {
        const errPayload = (await verifyRes.json().catch(() => null)) as unknown;
        setStatusDetail(
          extractSafeErrorMessage(
            errPayload,
            'Passkey registration could not be verified. Please try again.',
          ),
        );
        setUiState('server_error');
        return;
      }

      const verified = (await verifyRes.json()) as RegisterVerifySuccessResponse;
      setRegisteredSummary(verified);
      setStatusDetail(
        `Registered passkey "${verified.credential.friendlyName}" (${verified.credential.deviceType}) for ${verified.user.email}. Continue to Sign In to start a verified session.`,
      );
      setUiState('success');
      setEmail('');
      setDisplayName('');
      setFriendlyName('');
      setTouched({ email: false, displayName: false });
      setFieldErrors({});
    } catch (error) {
      setUiState(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  const descriptor = describePasskeyUiState(uiState, 'register', statusDetail);
  const isLoading = uiState === 'loading';

  return (
    <div className="hero-grid">
      <section className="card">
        <span className="eyebrow">Passwordless Account Creation</span>
        <h1 id="main-content" tabIndex={-1}>
          Create your passkey account
        </h1>
        <p>
          Create an account protected solely by a discoverable passkey. You will never be asked to
          invent a password or set up SMS codes.
        </p>

        <form method="POST" onSubmit={handleSubmit} noValidate aria-labelledby={formHeadingId}>
          <h2 id={formHeadingId} className="hint form-subheading">
            Account details
          </h2>

          <div className="field">
            <label htmlFor={emailId}>
              Email address <span aria-hidden="true">*</span>
            </label>
            <span id={emailHintId} className="hint">
              Used as your account identifier and normalized to lowercase.
            </span>
            <input
              ref={emailRef}
              id={emailId}
              name="email"
              type="email"
              autoComplete="email"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              enterKeyHint="next"
              required
              disabled={isLoading}
              value={email}
              aria-invalid={fieldErrors.email ? true : undefined}
              aria-describedby={fieldErrors.email ? `${emailHintId} ${emailErrorId}` : emailHintId}
              onChange={(e) => {
                const next = e.target.value;
                setEmail(next);
                if (fieldErrors.email && !validateEmail(next)) {
                  setFieldErrors((prev) => ({ ...prev, email: undefined }));
                }
              }}
              onBlur={() => {
                if (email.length > 0 || touched.email) {
                  setTouched((prev) => ({ ...prev, email: true }));
                  setFieldErrors((prev) => ({ ...prev, email: validateEmail(email) }));
                }
              }}
            />
            {fieldErrors.email ? (
              <p id={emailErrorId} className="field-error">
                <span aria-hidden="true">!</span> {fieldErrors.email}
              </p>
            ) : null}
          </div>

          <div className="field">
            <label htmlFor={displayNameId}>
              Display name <span aria-hidden="true">*</span>
            </label>
            <span id={displayNameHintId} className="hint">
              Shown inside your device passkey selector (1–64 characters).
            </span>
            <input
              ref={displayNameRef}
              id={displayNameId}
              name="displayName"
              type="text"
              autoComplete="name"
              enterKeyHint="next"
              required
              maxLength={64}
              disabled={isLoading}
              value={displayName}
              aria-invalid={fieldErrors.displayName ? true : undefined}
              aria-describedby={
                fieldErrors.displayName
                  ? `${displayNameHintId} ${displayNameErrorId}`
                  : displayNameHintId
              }
              onChange={(e) => {
                const next = e.target.value;
                setDisplayName(next);
                if (fieldErrors.displayName && !validateDisplayName(next)) {
                  setFieldErrors((prev) => ({ ...prev, displayName: undefined }));
                }
              }}
              onBlur={() => {
                if (displayName.length > 0 || touched.displayName) {
                  setTouched((prev) => ({ ...prev, displayName: true }));
                  setFieldErrors((prev) => ({
                    ...prev,
                    displayName: validateDisplayName(displayName),
                  }));
                }
              }}
            />
            {fieldErrors.displayName ? (
              <p id={displayNameErrorId} className="field-error">
                <span aria-hidden="true">!</span> {fieldErrors.displayName}
              </p>
            ) : null}
          </div>

          <div className="field">
            <label htmlFor={friendlyNameId}>Passkey label (optional)</label>
            <span id={friendlyNameHintId} className="hint">
              Helps identify this device later, such as Personal Laptop or Security Key.
            </span>
            <input
              ref={friendlyNameRef}
              id={friendlyNameId}
              name="friendlyName"
              type="text"
              autoComplete="off"
              enterKeyHint="done"
              maxLength={64}
              disabled={isLoading}
              value={friendlyName}
              aria-invalid={fieldErrors.friendlyName ? true : undefined}
              aria-describedby={
                fieldErrors.friendlyName
                  ? `${friendlyNameHintId} ${friendlyNameErrorId}`
                  : friendlyNameHintId
              }
              onChange={(e) => {
                const next = e.target.value;
                setFriendlyName(next);
                if (fieldErrors.friendlyName && !validateFriendlyName(next)) {
                  setFieldErrors((prev) => ({ ...prev, friendlyName: undefined }));
                }
              }}
              onBlur={() => {
                setFieldErrors((prev) => ({
                  ...prev,
                  friendlyName: validateFriendlyName(friendlyName),
                }));
              }}
            />
            {fieldErrors.friendlyName ? (
              <p id={friendlyNameErrorId} className="field-error">
                <span aria-hidden="true">!</span> {fieldErrors.friendlyName}
              </p>
            ) : null}
          </div>

          <div className="actions-row">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isLoading}
              aria-busy={isLoading}
            >
              {isLoading ? 'Creating passkey…' : 'Create account with passkey'}
            </button>
          </div>
        </form>

        {uiState !== 'idle' ? <StatusBanner state={descriptor} /> : null}

        {registeredSummary ? (
          <div className="actions-row">
            <Link href="/signin" className="btn btn-secondary">
              Continue to sign in
            </Link>
          </div>
        ) : null}
      </section>

      <div className="stack-lg">
        <PasskeyExplainer />
      </div>
    </div>
  );
}
