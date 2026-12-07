import type { ReactNode } from 'react';
import { PASSKEY_PRIVACY_GUARANTEE } from '@/lib/ui/passkey-states';
import { SiteHeader } from './SiteHeader';

export function AppShell({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <>
      <SiteHeader />
      <main className="app-container main-content">{children}</main>
      <footer className="site-footer">
        <div className="app-container footer-inner">
          <span>
            <strong>Keyguard Passkey</strong> &mdash; Standalone passwordless WebAuthn
            authentication service (<code>apps/passkey-auth</code>).
          </span>
          <span>{PASSKEY_PRIVACY_GUARANTEE}</span>
        </div>
      </footer>
    </>
  );
}
