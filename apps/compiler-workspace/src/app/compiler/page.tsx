import { redirect } from 'next/navigation';
import { isValidAppRole, requireRecentPasskeyVerification } from '@passkey-auth/auth-session';
import { AccessDeniedView } from '@/components/AccessDeniedView';
import { AuthenticatedHeader } from '@/components/AuthenticatedHeader';
import { CompilerWorkspaceView } from '@/components/CompilerWorkspaceView';
import { buildCompilerServiceDeps, resolveCompilerPageAccess } from '@/lib/auth/server-context';
import { listOwnerPolicies } from '@/lib/compiler/compiler-service';

export const dynamic = 'force-dynamic';

export default async function CompilerHomePage() {
  const access = await resolveCompilerPageAccess('/compiler', ['user', 'admin']);

  if (access.status === 'redirect') {
    redirect(access.location);
  }

  if (access.status === 'forbidden' || !isValidAppRole(access.auth.role)) {
    return (
      <AccessDeniedView reason="Your account role is not authorized to open the compiler workspace." />
    );
  }

  const deps = buildCompilerServiceDeps();
  const { policies, auditEvents } = await listOwnerPolicies(deps, access.auth);

  let recentPasskeyVerified = false;
  try {
    requireRecentPasskeyVerification(access.auth, deps.recentPasskeyMaxAgeSeconds);
    recentPasskeyVerified = true;
  } catch {
    recentPasskeyVerified = false;
  }

  return (
    <>
      <AuthenticatedHeader displayName={access.displayName} role={access.auth.role} />
      <CompilerWorkspaceView
        initialPolicies={policies}
        initialAuditEvents={auditEvents}
        recentPasskeyVerified={recentPasskeyVerified}
      />
    </>
  );
}
