import type { Metadata } from 'next';
import { RecoverAccountView } from '@/components/views/RecoverAccountView';

export const metadata: Metadata = {
  title: 'Recover Account | Keyguard Passkey',
};

export default function RecoverPage() {
  return <RecoverAccountView />;
}
