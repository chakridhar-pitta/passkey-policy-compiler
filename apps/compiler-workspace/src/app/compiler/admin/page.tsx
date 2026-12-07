import Link from 'next/link';
import { redirect } from 'next/navigation';
import { AccessDeniedView } from '@/components/AccessDeniedView';
import { AuthenticatedHeader } from '@/components/AuthenticatedHeader';
import { buildCompilerServiceDeps, resolveCompilerPageAccess } from '@/lib/auth/server-context';
import { getAdminGovernanceDiagnostics } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export default async function CompilerAdminPage() {
  const access = await resolveCompilerPageAccess('/compiler/admin', ['admin']);

  if (access.status === 'redirect') {
    redirect(access.location);
  }

  if (access.status === 'forbidden') {
    return (
      <>
        <AuthenticatedHeader displayName={access.displayName} role={access.auth.role} />
        <AccessDeniedView reason="Administrator role (`admin`) is required to inspect workspace governance telemetry." />
      </>
    );
  }

  const deps = buildCompilerServiceDeps();
  const diagnostics = await getAdminGovernanceDiagnostics(deps, access.auth, access.requestId);

  return (
    <>
      <AuthenticatedHeader displayName={access.displayName} role={access.auth.role} />
      <main className="workspace-container workspace-main">
        <section className="card">
          <span className="eyebrow">Admin Governance</span>
          <h1 id="main-content" tabIndex={-1}>
            Compiler Security Governance Diagnostics
          </h1>
          <p>
            Restricted to verified sessions with <code>admin</code> role. Shows aggregate counts and
            redacted security event metadata only.
          </p>
          <ul>
            <li>
              <strong>Total compiled policies:</strong> {diagnostics.totalPolicies}
            </li>
            <li>
              <strong>Private validator artifacts:</strong> {diagnostics.totalArtifacts}
            </li>
            <li>
              <strong>Blocked security actions:</strong> {diagnostics.blockedSecurityEvents}
            </li>
          </ul>
          <div className="actions-row">
            <Link href="/compiler" className="btn btn-secondary">
              Back to compiler workspace
            </Link>
          </div>
        </section>

        <section className="card">
          <h2>Recent Audit Activity Across Workspace</h2>
          {diagnostics.recentEvents.length === 0 ? (
            <p>No workspace audit events recorded.</p>
          ) : (
            <ul>
              {diagnostics.recentEvents.map((evt) => (
                <li key={evt.id}>
                  <code>{evt.eventType}</code> &mdash; <span className="pill">{evt.outcome}</span>{' '}
                  {evt.reasonCode ? <code>{evt.reasonCode}</code> : null} (
                  <code>{evt.createdAt}</code>)
                </li>
              ))}
            </ul>
          )}
        </section>
      </main>
    </>
  );
}
