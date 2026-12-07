import type { Metadata } from 'next';
import { CreateAccountView } from '@/components/views/CreateAccountView';

export const metadata: Metadata = {
  title: 'Create Account | Keyguard Passkey',
};

export default function RegisterPage() {
  return <CreateAccountView />;
}
