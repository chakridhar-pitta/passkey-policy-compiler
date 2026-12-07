'use client';

import {
  browserSupportsWebAuthn,
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';
import { useRouter } from 'next/navigation';
import { type FormEvent, useRef, useState } from 'react';
import { StatusBanner } from '@/components/ui/StatusBanner';
import type {
  AccountOverviewData,
  SafeAuditEventSummary,
  SafeCredentialSummary,
} from '@/lib/account/account-queries';
import {
  classifyBrowserCeremonyError,
  describePasskeyUiState,
  extractSafeErrorMessage,
  type UiStateKind,
} from '@/lib/ui/passkey-states';

export interface AccountViewProps {
  user: {
    id: string;
    email: string;
    displayName: string;
  };
  session: {
    id: string;
    authTime: string;
    expiresAt: string;
    absoluteExpiresAt: string;
    stepUpValid?: boolean;
  };
  overview: AccountOverviewData;
}

interface StepUpOptionsResponse {
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

interface AddOptionsResponse {
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}

function formatSyncStatus(cred: SafeCredentialSummary): string {
  const scope = cred.deviceType === 'multiDevice' ? 'Multi-device' : 'Single-device';
  if (cred.backedUp) {
    return `${scope} (Synced / backed up)`;
  }
  if (cred.backupEligible) {
    return `${scope} (Backup-eligible)`;
  }
  return `${scope} (Device-bound)`;
}

export function AccountView({ user, session, overview }: Readonly<AccountViewProps>) {
  const router = useRouter();
  const inFlightRef = useRef(false);

  const [uiState, setUiState] = useState<UiStateKind>('idle');
  const [statusTitle, setStatusTitle] = useState<string | undefined>(undefined);
  const [statusDetail, setStatusDetail] = useState<string | undefined>(undefined);

  const [credentials, setCredentials] = useState<SafeCredentialSummary[]>(overview.credentials);
  const [auditEvents, setAuditEvents] = useState<SafeAuditEventSummary[]>(overview.auditEvents);
  const [recoveryCount, setRecoveryCount] = useState<number>(overview.recoveryRemainingCount);
  const [activeSessions, setActiveSessions] = useState<number>(overview.activeSessionCount);
  const [authTime, setAuthTime] = useState<string>(session.authTime);
  const [stepUpValid, setStepUpValid] = useState<boolean>(session.stepUpValid ?? true);

  const [editingCredentialId, setEditingCredentialId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState<string>('');
  const [newPasskeyName, setNewPasskeyName] = useState<string>('');

  const [oneTimeCodes, setOneTimeCodes] = useState<string[] | null>(null);
  const [oneTimeBatchVersion, setOneTimeBatchVersion] = useState<number | null>(null);

  function setStatus(kind: UiStateKind, detail?: string, title?: string): void {
    setUiState(kind);
    setStatusDetail(detail);
    setStatusTitle(title);
  }

  async function refreshSecuritySnapshot(): Promise<void> {
    const [credRes, auditRes, recoveryRes] = await Promise.all([
      fetch('/api/credentials', { credentials: 'same-origin', cache: 'no-store' }),
      fetch('/api/audit/events', { credentials: 'same-origin', cache: 'no-store' }),
      fetch('/api/recovery/codes/status', { credentials: 'same-origin', cache: 'no-store' }),
    ]);

    if (credRes.ok) {
      const credJson = (await credRes.json()) as { credentials: SafeCredentialSummary[] };
      setCredentials(credJson.credentials);
    }
    if (auditRes.ok) {
      const auditJson = (await auditRes.json()) as { events: SafeAuditEventSummary[] };
      setAuditEvents(auditJson.events);
    }
    if (recoveryRes.ok) {
      const recJson = (await recoveryRes.json()) as { remainingCount: number };
      setRecoveryCount(recJson.remainingCount);
    }
    router.refresh();
  }

  /**
   * Executes a real WebAuthn assertion with userVerification=required to refresh step-up state.
   */
  async function performPasskeyStepUp(): Promise<boolean> {
    if (!browserSupportsWebAuthn()) {
      setStatus('unsupported');
      return false;
    }

    const optRes = await fetch('/api/auth/step-up/options', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });

    if (!optRes.ok) {
      const errPayload = (await optRes.json().catch(() => null)) as unknown;
      setStatus(
        'server_error',
        extractSafeErrorMessage(errPayload, 'Unable to start passkey verification.'),
      );
      return false;
    }

    const { challengeId, options } = (await optRes.json()) as StepUpOptionsResponse;
    const assertion = await startAuthentication({ optionsJSON: options });

    const verifyRes = await fetch('/api/auth/step-up/verify', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId, response: assertion }),
    });

    if (!verifyRes.ok) {
      const errPayload = (await verifyRes.json().catch(() => null)) as unknown;
      setStatus(
        'server_error',
        extractSafeErrorMessage(errPayload, 'Passkey verification failed. Please try again.'),
      );
      return false;
    }

    const verifyJson = (await verifyRes.json()) as {
      session: { authTime: string; stepUpValid: boolean };
    };
    setAuthTime(verifyJson.session.authTime);
    setStepUpValid(true);
    return true;
  }

  async function handleManualStepUp(): Promise<void> {
    if (inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    setStatus(
      'loading',
      'Approve the passkey prompt on your device to verify presence…',
      'Verifying your passkey…',
    );

    try {
      const ok = await performPasskeyStepUp();
      if (ok) {
        await refreshSecuritySnapshot();
        setStatus(
          'success',
          'Fresh passkey user verification confirmed. Sensitive account actions are unlocked.',
          'Passkey verification confirmed',
        );
      }
    } catch (error) {
      setStatus(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleSignOut(): Promise<void> {
    if (inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    setStatus('loading', 'Revoking your opaque server-side session…', 'Signing out…');

    try {
      const response = await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
      });

      if (!response.ok) {
        const errPayload = (await response.json().catch(() => null)) as unknown;
        setStatus(
          'server_error',
          extractSafeErrorMessage(errPayload, 'Sign-out failed. Please try again.'),
        );
        return;
      }

      setOneTimeCodes(null);
      router.push('/signin');
      router.refresh();
    } catch {
      setStatus('network_error');
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleRevokeOtherSessions(): Promise<void> {
    if (inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    setStatus(
      'loading',
      'Confirming your passkey before revoking all other active sessions…',
      'Revoking other sessions…',
    );

    try {
      if (!stepUpValid) {
        const verified = await performPasskeyStepUp();
        if (!verified) {
          return;
        }
      }

      let response = await fetch('/api/auth/logout-all', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });

      if (response.status === 403) {
        const verified = await performPasskeyStepUp();
        if (!verified) {
          return;
        }
        response = await fetch('/api/auth/logout-all', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        });
      }

      if (!response.ok) {
        const errPayload = (await response.json().catch(() => null)) as unknown;
        setStatus(
          'server_error',
          extractSafeErrorMessage(errPayload, 'Unable to revoke other sessions.'),
        );
        return;
      }

      const json = (await response.json()) as { revokedCount: number };
      setActiveSessions(1);
      await refreshSecuritySnapshot();
      setStatus(
        'success',
        `Revoked ${json.revokedCount} other active session${json.revokedCount === 1 ? '' : 's'}. Only your current session remains active.`,
        'Other sessions revoked',
      );
    } catch (error) {
      setStatus(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleRenameSubmit(
    event: FormEvent<HTMLFormElement>,
    credentialId: string,
  ): Promise<void> {
    event.preventDefault();
    if (inFlightRef.current) {
      return;
    }

    const trimmed = renameDraft.trim();
    if (!trimmed || trimmed.length > 64) {
      setStatus('server_error', 'Passkey name must be between 1 and 64 characters.');
      return;
    }

    inFlightRef.current = true;
    setStatus('loading', 'Saving passkey label…', 'Renaming passkey…');

    try {
      const response = await fetch(`/api/credentials/${encodeURIComponent(credentialId)}`, {
        method: 'PATCH',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ friendlyName: trimmed }),
      });

      if (!response.ok) {
        const errPayload = (await response.json().catch(() => null)) as unknown;
        setStatus('server_error', extractSafeErrorMessage(errPayload, 'Unable to rename passkey.'));
        return;
      }

      setEditingCredentialId(null);
      setRenameDraft('');
      await refreshSecuritySnapshot();
      setStatus('success', `Renamed passkey to "${trimmed}".`, 'Passkey renamed');
    } catch {
      setStatus('network_error');
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleAddPasskey(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (inFlightRef.current) {
      return;
    }

    if (!browserSupportsWebAuthn()) {
      setStatus('unsupported');
      return;
    }

    const trimmedName = newPasskeyName.trim();
    if (trimmedName.length > 64) {
      setStatus('server_error', 'Passkey name must be 64 characters or fewer.');
      return;
    }

    inFlightRef.current = true;
    setStatus(
      'loading',
      'Follow your browser prompt to register an additional passkey for this account…',
      'Adding another passkey…',
    );

    try {
      if (!stepUpValid) {
        const verified = await performPasskeyStepUp();
        if (!verified) {
          return;
        }
      }

      let optRes = await fetch('/api/credentials/register/options', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(trimmedName ? { friendlyName: trimmedName } : {}),
      });

      if (optRes.status === 403) {
        const verified = await performPasskeyStepUp();
        if (!verified) {
          return;
        }
        optRes = await fetch('/api/credentials/register/options', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(trimmedName ? { friendlyName: trimmedName } : {}),
        });
      }

      if (!optRes.ok) {
        const errPayload = (await optRes.json().catch(() => null)) as unknown;
        setStatus(
          'server_error',
          extractSafeErrorMessage(errPayload, 'Unable to start new passkey enrollment.'),
        );
        return;
      }

      const { challengeId, options } = (await optRes.json()) as AddOptionsResponse;
      const attestation = await startRegistration({ optionsJSON: options });

      const verifyRes = await fetch('/api/credentials/register/verify', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId,
          response: attestation,
          ...(trimmedName ? { friendlyName: trimmedName } : {}),
        }),
      });

      if (!verifyRes.ok) {
        const errPayload = (await verifyRes.json().catch(() => null)) as unknown;
        setStatus(
          verifyRes.status === 409 ? 'duplicate' : 'server_error',
          extractSafeErrorMessage(errPayload, 'Unable to verify your new passkey.'),
        );
        return;
      }

      const verifyJson = (await verifyRes.json()) as { credential: SafeCredentialSummary };
      setNewPasskeyName('');
      await refreshSecuritySnapshot();
      setStatus(
        'success',
        `Added passkey "${verifyJson.credential.friendlyName}" (${formatSyncStatus(verifyJson.credential)}).`,
        'Additional passkey added',
      );
    } catch (error) {
      setStatus(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleRemovePasskey(cred: SafeCredentialSummary): Promise<void> {
    if (inFlightRef.current) {
      return;
    }

    inFlightRef.current = true;
    setStatus(
      'loading',
      `Verifying passkey authority before removing "${cred.friendlyName}"…`,
      'Removing passkey…',
    );

    try {
      if (!stepUpValid) {
        const verified = await performPasskeyStepUp();
        if (!verified) {
          return;
        }
      }

      let response = await fetch(`/api/credentials/${encodeURIComponent(cred.id)}`, {
        method: 'DELETE',
        credentials: 'same-origin',
      });

      if (response.status === 403) {
        const verified = await performPasskeyStepUp();
        if (!verified) {
          return;
        }
        response = await fetch(`/api/credentials/${encodeURIComponent(cred.id)}`, {
          method: 'DELETE',
          credentials: 'same-origin',
        });
      }

      if (!response.ok) {
        const errPayload = (await response.json().catch(() => null)) as unknown;
        setStatus(
          'server_error',
          extractSafeErrorMessage(errPayload, 'Unable to remove that passkey.'),
        );
        await refreshSecuritySnapshot();
        return;
      }

      const json = (await response.json()) as { remainingPasskeys: number };
      await refreshSecuritySnapshot();
      setStatus(
        'success',
        `Removed "${cred.friendlyName}". ${json.remainingPasskeys} active passkey${json.remainingPasskeys === 1 ? ' remains' : 's remain'}.`,
        'Passkey removed',
      );
    } catch (error) {
      setStatus(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleGenerateRecoveryCodes(): Promise<void> {
    if (inFlightRef.current) {
      return;
    }

    inFlightRef.current = true;
    setStatus(
      'loading',
      'Verify your passkey on your device to mint a fresh one-time recovery code set…',
      'Generating one-time recovery codes…',
    );

    try {
      // Recovery-code generation always requires a fresh passkey user-verification ceremony.
      const verified = await performPasskeyStepUp();
      if (!verified) {
        return;
      }

      const response = await fetch('/api/recovery/codes/regenerate', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });

      if (!response.ok) {
        const errPayload = (await response.json().catch(() => null)) as unknown;
        setStatus(
          'server_error',
          extractSafeErrorMessage(errPayload, 'Unable to generate one-time recovery codes.'),
        );
        return;
      }

      const json = (await response.json()) as {
        batchVersion: number;
        codes: string[];
        remainingCount: number;
      };
      setOneTimeCodes(json.codes);
      setOneTimeBatchVersion(json.batchVersion);
      setRecoveryCount(json.remainingCount);
      await refreshSecuritySnapshot();
      setStatus(
        'success',
        'Generated 10 one-time recovery codes. Copy and store them safely now—each code is shown only once.',
        'One-time recovery codes generated',
      );
    } catch (error) {
      setStatus(classifyBrowserCeremonyError(error));
    } finally {
      inFlightRef.current = false;
    }
  }

  async function handleCopyRecoveryCodes(): Promise<void> {
    if (!oneTimeCodes) {
      return;
    }
    try {
      await navigator.clipboard.writeText(oneTimeCodes.join('\n'));
      setStatus('success', 'Copied recovery codes to your clipboard.', 'Recovery codes copied');
    } catch {
      setStatus(
        'server_error',
        'Clipboard access was blocked by the browser. Please write down or copy the codes manually.',
      );
    }
  }

  async function handleRefreshAuditEvents(): Promise<void> {
    if (inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    try {
      await refreshSecuritySnapshot();
      setStatus('success', 'Refreshed recent security activity.', 'Security activity updated');
    } catch {
      setStatus('network_error');
    } finally {
      inFlightRef.current = false;
    }
  }

  const descriptor = describePasskeyUiState(uiState, 'account', statusDetail, statusTitle);
  const isBusy = uiState === 'loading';

  return (
    <>
      <section className="card">
        <span className="eyebrow">Authenticated Account Security</span>
        <h1 id="main-content" tabIndex={-1}>
          Welcome, {user.displayName}
        </h1>
        <p>
          Signed in as <code>{user.email}</code> with an opaque <code>HttpOnly</code> session.
          Sensitive changes require fresh passkey verification.
        </p>

        <div className="actions-row">
          <a href="/compiler" className="btn btn-primary">
            Open Compiler Workspace
          </a>
          <button
            type="button"
            className="btn btn-primary"
            disabled={isBusy}
            aria-busy={isBusy}
            onClick={() => void handleManualStepUp()}
          >
            Verify passkey now
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={isBusy}
            aria-busy={isBusy}
            onClick={() => void handleRevokeOtherSessions()}
          >
            Revoke all other sessions
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={isBusy}
            aria-busy={isBusy}
            onClick={() => void handleSignOut()}
          >
            Sign out
          </button>
        </div>

        {uiState !== 'idle' ? <StatusBanner state={descriptor} /> : null}
      </section>

      <div className="card-grid">
        <section className="card">
          <h2>Session &amp; Verification Status</h2>
          <ul>
            <li>
              <strong>Session protection:</strong> Opaque server-side <code>HttpOnly</code> cookie
              (no <code>localStorage</code> tokens)
            </li>
            <li>
              <strong>Fresh passkey check:</strong>{' '}
              <span className="pill-tag">
                {stepUpValid ? 'Verified recently' : 'Verification required'}
              </span>
            </li>
            <li>
              <strong>Last passkey verification:</strong> <code>{authTime}</code>
            </li>
            <li>
              <strong>Idle expiry:</strong> <code>{session.expiresAt}</code>
            </li>
            <li>
              <strong>Active sessions on account:</strong> {activeSessions}
            </li>
          </ul>
        </section>

        <section className="card">
          <h2>One-Time Recovery Codes</h2>
          <p>
            Recovery codes are the only fallback if all passkeys are lost. Each code uses CSPRNG
            entropy, is stored only as a keyed hash, and can be used once to revoke existing
            sessions and enroll a new passkey immediately.
          </p>
          <p>
            <strong>Unused active recovery codes:</strong>{' '}
            <span data-testid="recovery-remaining-count">{recoveryCount}</span>
          </p>

          <div className="actions-row">
            <button
              type="button"
              className="btn btn-primary"
              disabled={isBusy}
              aria-busy={isBusy}
              onClick={() => void handleGenerateRecoveryCodes()}
            >
              Verify passkey &amp; generate recovery codes
            </button>
          </div>

          {oneTimeCodes ? (
            <div className="recovery-vault" role="region" aria-label="One-time recovery codes">
              <h3>Save your recovery codes now (Batch #{oneTimeBatchVersion ?? 1})</h3>
              <p>
                These codes are displayed <strong>only once</strong>. Generating new codes
                invalidates previous unused codes.
              </p>
              <ol className="recovery-grid">
                {oneTimeCodes.map((code) => (
                  <li key={code} className="recovery-code-item">
                    {code}
                  </li>
                ))}
              </ol>
              <div className="actions-row">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void handleCopyRecoveryCodes()}
                >
                  Copy all codes
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setOneTimeCodes(null)}
                >
                  I have saved these codes
                </button>
              </div>
            </div>
          ) : null}
        </section>
      </div>

      <section className="card">
        <h2>Enrolled Passkeys</h2>
        <p>
          Internal credential identifiers and public keys remain hidden on the server. Removing your
          final passkey is blocked unless active one-time recovery codes exist on your account.
        </p>

        {credentials.length === 0 ? (
          <p>
            No active passkeys are registered on this account. Add a passkey below while your
            current verified session is active.
          </p>
        ) : (
          <div className="data-table-wrap">
            <table className="data-table">
              <caption>Public credentials registered to this account</caption>
              <thead>
                <tr>
                  <th scope="col">Credential name</th>
                  <th scope="col">Backup &amp; sync status</th>
                  <th scope="col">Transports</th>
                  <th scope="col">Created</th>
                  <th scope="col">Last used</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {credentials.map((cred) => {
                  const isEditing = editingCredentialId === cred.id;
                  return (
                    <tr key={cred.id}>
                      <td>
                        {isEditing ? (
                          <form
                            className="inline-rename-form"
                            onSubmit={(e) => void handleRenameSubmit(e, cred.id)}
                          >
                            <label htmlFor={`rename-${cred.id}`} className="hint">
                              New name
                            </label>
                            <input
                              id={`rename-${cred.id}`}
                              type="text"
                              className="inline-rename-input"
                              maxLength={64}
                              value={renameDraft}
                              onChange={(e) => setRenameDraft(e.target.value)}
                              disabled={isBusy}
                            />
                            <button
                              type="submit"
                              className="btn btn-primary btn-sm"
                              disabled={isBusy}
                            >
                              Save name
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={isBusy}
                              onClick={() => {
                                setEditingCredentialId(null);
                                setRenameDraft('');
                              }}
                            >
                              Cancel
                            </button>
                          </form>
                        ) : (
                          <strong>{cred.friendlyName}</strong>
                        )}
                      </td>
                      <td>{formatSyncStatus(cred)}</td>
                      <td>
                        <code>{cred.transports.join(', ') || 'unspecified'}</code>
                      </td>
                      <td>
                        <code>{cred.createdAt}</code>
                      </td>
                      <td>
                        <code>{cred.lastUsedAt ?? 'Never'}</code>
                      </td>
                      <td>
                        <div className="action-cell">
                          {!isEditing ? (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={isBusy}
                              aria-label={`Rename passkey ${cred.friendlyName}`}
                              onClick={() => {
                                setEditingCredentialId(cred.id);
                                setRenameDraft(cred.friendlyName);
                              }}
                            >
                              Rename
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={isBusy}
                            aria-label={`Remove passkey ${cred.friendlyName}`}
                            onClick={() => void handleRemovePasskey(cred)}
                          >
                            Remove
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <form className="card-muted mt-5" onSubmit={(e) => void handleAddPasskey(e)}>
          <h3>Add another passkey</h3>
          <div className="field">
            <label htmlFor="add-passkey-name">New passkey label (optional)</label>
            <input
              id="add-passkey-name"
              name="friendlyName"
              type="text"
              maxLength={64}
              placeholder="e.g., Backup Security Key"
              value={newPasskeyName}
              onChange={(e) => setNewPasskeyName(e.target.value)}
              disabled={isBusy}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={isBusy} aria-busy={isBusy}>
            Add another passkey
          </button>
        </form>
      </section>

      <section className="card">
        <div className="section-header-row">
          <h2>Recent Security Events</h2>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={isBusy}
            onClick={() => void handleRefreshAuditEvents()}
          >
            Refresh events
          </button>
        </div>
        {auditEvents.length === 0 ? (
          <p className="mt-4">No security events recorded yet for this account.</p>
        ) : (
          <ul className="mt-4">
            {auditEvents.map((evt) => (
              <li key={evt.id}>
                <code>{evt.eventType}</code> &mdash; <span className="pill-tag">{evt.outcome}</span>{' '}
                (<code>{evt.createdAt}</code>)
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
