import type { Metadata } from 'next';
import { SignInView } from '@/components/views/SignInView';

export const metadata: Metadata = {
  title: 'Sign In | Keyguard Passkey',
};

export default function SignInPage() {
  return <SignInView />;
}
