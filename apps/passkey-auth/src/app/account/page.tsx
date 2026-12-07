import type { Metadata } from 'next';
import { redirect } from 'next/navigation';
import { AccountView } from '@/components/views/AccountView';
import { getAccountOverviewForUser } from '@/lib/account/account-queries';
import { isStepUpFresh } from '@/lib/account/account-security-service';
import { getServerSession } from '@/lib/session/server-session';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Account Security | Keyguard Passkey',
};

export default async function AccountPage() {
  const serverSession = await getServerSession();
  if (!serverSession) {
    redirect('/signin');
  }

  const overview = await getAccountOverviewForUser(serverSession.user.id);
  const initialStepUpValid = isStepUpFresh(new Date(serverSession.session.authTime));

  return (
    <AccountView
      user={serverSession.user}
      session={{ ...serverSession.session, stepUpValid: initialStepUpValid }}
      overview={overview}
    />
  );
}
