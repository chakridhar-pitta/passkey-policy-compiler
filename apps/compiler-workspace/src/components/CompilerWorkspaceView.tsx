'use client';

import { type FormEvent, useMemo, useRef, useState } from 'react';
import type { SafeCompilerAuditRow, SavedPolicyRecord } from '@/db/session-store';
import { DISABLED_SANDBOX_ACTIONS } from '@/lib/compiler/disabled-actions';

export interface CompilerWorkspaceViewProps {
  initialPolicies: SavedPolicyRecord[];
  initialAuditEvents: SafeCompilerAuditRow[];
  recentPasskeyVerified: boolean;
}

const DEFAULT_POLICY_DSL = [
  '# Strict Enterprise Passphrase Policy',
  'min_length = 14',
  'max_length = 128',
  'require_upper = true',
  'require_lower = true',
  'require_digit = true',
  'require_special = true',
  'ban_repeats = true',
  'forbid_dictionary = true',
  'min_entropy = 60',
].join('\n');

interface LocalTesterFeedback {
  readonly length: number;
  readonly hasUpper: boolean;
  readonly hasLower: boolean;
  readonly hasDigit: boolean;
  readonly hasSpecial: boolean;
  readonly estimatedEntropyBits: number;
}

function evaluateSyntheticPasswordLocally(candidate: string): LocalTesterFeedback {
  let pool = 0;
  const hasUpper = /[A-Z]/.test(candidate);
  const hasLower = /[a-z]/.test(candidate);
  const hasDigit = /\d/.test(candidate);
  const hasSpecial = /[^A-Za-z0-9]/.test(candidate);
  if (hasUpper) pool += 26;
  if (hasLower) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSpecial) pool += 32;
  const entropy =
    pool > 0 && candidate.length > 0 ? Math.round(candidate.length * Math.log2(pool)) : 0;

  return {
    length: candidate.length,
    hasUpper,
    hasLower,
    hasDigit,
    hasSpecial,
    estimatedEntropyBits: entropy,
  };
}

export function CompilerWorkspaceView({
  initialPolicies,
  initialAuditEvents,
  recentPasskeyVerified,
}: Readonly<CompilerWorkspaceViewProps>) {
  const inFlightRef = useRef(false);
  const [policyName, setPolicyName] = useState('Enterprise Baseline');
  const [dslSource, setDslSource] = useState(DEFAULT_POLICY_DSL);
  const [policies, setPolicies] = useState<SavedPolicyRecord[]>(initialPolicies);
  const [auditEvents, setAuditEvents] = useState<SafeCompilerAuditRow[]>(initialAuditEvents);
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{
    tone: 'success' | 'error' | 'warning';
    text: string;
    showStepUpLink?: boolean;
  } | null>(null);
  const [syntheticSample, setSyntheticSample] = useState('Tr0ub4dor!Secure#92');

  const localFeedback = useMemo(
    () => evaluateSyntheticPasswordLocally(syntheticSample),
    [syntheticSample],
  );

  async function refreshPolicies(): Promise<void> {
    const res = await fetch('/compiler/api/policies', {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (res.ok) {
      const json = (await res.json()) as {
        policies: SavedPolicyRecord[];
        auditEvents: SafeCompilerAuditRow[];
      };
      setPolicies(json.policies);
      setAuditEvents(json.auditEvents);
    }
  }

  async function handleCompileSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (inFlightRef.current) {
      return;
    }

    inFlightRef.current = true;
    setBusy(true);
    setStatusMessage(null);

    try {
      const res = await fetch('/compiler/api/compile', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: policyName, dslSource }),
      });

      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as {
          error?: { message?: string };
        } | null;
        setStatusMessage({
          tone: 'error',
          text: err?.error?.message ?? 'Policy compilation was rejected by server validation.',
        });
        await refreshPolicies();
        return;
      }

      await refreshPolicies();
      setStatusMessage({
        tone: 'success',
        text: 'Policy compiled and saved to your private owner workspace.',
      });
    } catch {
      setStatusMessage({
        tone: 'error',
        text: 'Unable to reach compiler server.',
      });
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  }

  async function handleExportValidator(artifactId: string): Promise<void> {
    if (inFlightRef.current) {
      return;
    }

    inFlightRef.current = true;
    setBusy(true);
    setStatusMessage(null);

    try {
      const res = await fetch(
        `/compiler/api/artifacts/${encodeURIComponent(artifactId)}/export-link`,
        {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        },
      );

      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as {
          error?: { code?: string; message?: string };
        } | null;
        const needsStepUp = res.status === 403 && err?.error?.code === 'STEP_UP_REQUIRED';
        setStatusMessage({
          tone: needsStepUp ? 'warning' : 'error',
          text: err?.error?.message ?? 'Export authorization failed.',
          showStepUpLink: needsStepUp,
        });
        return;
      }

      const json = (await res.json()) as { downloadUrl: string; expiresAt: string };
      setStatusMessage({
        tone: 'success',
        text: `Time-limited export authorized (expires ${json.expiresAt}). Starting private download…`,
      });
      window.location.assign(json.downloadUrl);
    } catch {
      setStatusMessage({
        tone: 'error',
        text: 'Unable to issue protected artifact export link.',
      });
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  }

  return (
    <main className="workspace-container workspace-main">
      <section className="card">
        <span className="eyebrow">Server-Protected Compiler Workspace</span>
        <h1 id="main-content" tabIndex={-1}>
          Password Policy Compiler &amp; Private Validator Artifacts
        </h1>
        <p>
          Policy compilation runs strictly server-side behind opaque session validation and per-user
          ownership isolation. Export of generated validators requires fresh passkey verification.
        </p>
        <p className="hint">
          Fresh passkey export status:{' '}
          <span className="pill">
            {recentPasskeyVerified
              ? 'Verified recently (exports unlocked)'
              : 'Re-verification needed for exports'}
          </span>
        </p>

        {statusMessage ? (
          <div
            className={`banner banner-${statusMessage.tone}`}
            role={statusMessage.tone === 'error' ? 'alert' : 'status'}
          >
            <p>{statusMessage.text}</p>
            {statusMessage.showStepUpLink ? (
              <p>
                <a href="/auth/account" className="btn btn-primary">
                  Verify passkey on Account Security
                </a>
              </p>
            ) : null}
          </div>
        ) : null}
      </section>

      <div className="grid-2">
        <section className="card">
          <h2>Protected Server Compiler</h2>
          <p>
            Submit an allowlisted Policy DSL configuration (max 16 KB, printable ASCII only).
            Synthesized C++ validators are written privately outside public static directories.
          </p>

          <form onSubmit={(e) => void handleCompileSubmit(e)}>
            <div className="field">
              <label htmlFor="policy-name">Policy name</label>
              <input
                id="policy-name"
                name="name"
                type="text"
                maxLength={64}
                required
                disabled={busy}
                value={policyName}
                onChange={(e) => setPolicyName(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="policy-dsl">Policy DSL</label>
              <textarea
                id="policy-dsl"
                name="dslSource"
                required
                disabled={busy}
                value={dslSource}
                onChange={(e) => setDslSource(e.target.value)}
              />
            </div>

            <button type="submit" className="btn btn-primary" disabled={busy} aria-busy={busy}>
              {busy ? 'Compiling on server…' : 'Compile & save policy'}
            </button>
          </form>
        </section>

        <section className="card">
          <h2>Client-Only Synthetic Password Lab</h2>
          <p>
            Safe local browser visualization only. Test strings entered here remain strictly in
            React component state and are never sent to the server or saved.
          </p>
          <div className="field">
            <label htmlFor="synthetic-password">Synthetic test string (client-only)</label>
            <input
              id="synthetic-password"
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={syntheticSample}
              onChange={(e) => setSyntheticSample(e.target.value)}
            />
          </div>
          <div className="card-muted">
            <p>
              <strong>Length:</strong> {localFeedback.length} chars &middot;{' '}
              <strong>Estimated entropy:</strong> {localFeedback.estimatedEntropyBits} bits
            </p>
            <p>
              <span className="pill">Upper: {localFeedback.hasUpper ? 'Yes' : 'No'}</span>{' '}
              <span className="pill">Lower: {localFeedback.hasLower ? 'Yes' : 'No'}</span>{' '}
              <span className="pill">Digit: {localFeedback.hasDigit ? 'Yes' : 'No'}</span>{' '}
              <span className="pill">Special: {localFeedback.hasSpecial ? 'Yes' : 'No'}</span>
            </p>
          </div>
        </section>
      </div>

      <section className="card">
        <h2>Your Saved Policies &amp; Private Validator Artifacts</h2>
        <p>Only resources owned by your authenticated account ID are visible here.</p>
        {policies.length === 0 ? (
          <p>No compiled policies saved for your account yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Policy name</th>
                  <th scope="col">Compiled IR summary</th>
                  <th scope="col">Created</th>
                  <th scope="col">Sensitive export</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((pol) => (
                  <tr key={pol.id}>
                    <td>
                      <strong>{pol.name}</strong>
                    </td>
                    <td>
                      <code>{pol.rulesSummaryJson}</code>
                    </td>
                    <td>
                      <code>{pol.createdAt}</code>
                    </td>
                    <td>
                      {pol.artifactId ? (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={busy}
                          onClick={() => void handleExportValidator(pol.artifactId!)}
                        >
                          Download C++ validator
                        </button>
                      ) : (
                        'None'
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="grid-2">
        <section className="card">
          <h2>Disabled Sandboxed Actions (Requires Isolation Design)</h2>
          <p>
            Per fail-closed security policy, un-sandboxed host execution features remain disabled
            until dedicated worker isolation is provisioned:
          </p>
          {DISABLED_SANDBOX_ACTIONS.map((item) => (
            <div key={item.id} className="card-muted">
              <div className="actions-row">
                <button type="button" className="btn btn-secondary" disabled>
                  {item.label}
                </button>
              </div>
              <p className="hint">{item.reason}</p>
            </div>
          ))}
        </section>

        <section className="card">
          <h2>Recent Workspace Audit Events</h2>
          {auditEvents.length === 0 ? (
            <p>No compiler audit events recorded yet.</p>
          ) : (
            <ul>
              {auditEvents.map((evt) => (
                <li key={evt.id}>
                  <code>{evt.eventType}</code> &mdash; <span className="pill">{evt.outcome}</span>{' '}
                  {evt.reasonCode ? <code>{evt.reasonCode}</code> : null} (
                  <code>{evt.createdAt}</code>)
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </main>
  );
}
