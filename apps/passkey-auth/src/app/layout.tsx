import type { Metadata, Viewport } from 'next';
import { headers } from 'next/headers';
import type { ReactNode } from 'react';
import { AppShell } from '@/components/ui/AppShell';
import './globals.css';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Keyguard Passkey — Passwordless Authentication',
  description:
    'Standalone passwordless WebAuthn/FIDO2 passkey authentication service with hardware-bound keys and opaque server sessions.',
};

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  colorScheme: 'light dark',
};

export default async function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  // Reading request headers ensures dynamic per-request CSP nonces are stamped on SSR scripts.
  await headers();

  return (
    <html lang="en">
      <body>
        <a href="#main-content" className="skip-link">
          Skip to main content
        </a>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
