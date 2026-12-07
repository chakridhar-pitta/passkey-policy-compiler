'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import type { AppRole } from '@passkey-auth/auth-session';

export interface AuthenticatedHeaderProps {
  displayName: string;
  role: AppRole;
}

export function AuthenticatedHeader({ displayName, role }: Readonly<AuthenticatedHeaderProps>) {
  const router = useRouter();
  const [signingOut, setSigningOut] = useState(false);

  async function handleSignOut(): Promise<void> {
    if (signingOut) {
      return;
    }
    setSigningOut(true);
    try {
      await fetch('/compiler/api/logout', {
        method: 'POST',
        credentials: 'same-origin',
      });
    } finally {
      router.replace('/auth/sign-in');
    }
  }

  return (
    <header className="workspace-header">
      <div className="workspace-container header-row">
        <Link href="/compiler" className="brand-title">
          Protected Policy Compiler Workspace
        </Link>

        <nav className="header-nav" aria-label="Workspace Navigation">
          <Link href="/compiler" className="btn btn-secondary">
            Compiler
          </Link>
          <Link href="/compiler/admin" className="btn btn-secondary">
            Admin ({role})
          </Link>
          <a href="/auth/account" className="btn btn-secondary">
            Account security
          </a>
          <span className="header-identity" aria-label="Authenticated account display name">
            {displayName}
          </span>
          <button
            type="button"
            className="btn btn-primary"
            disabled={signingOut}
            aria-busy={signingOut}
            onClick={() => void handleSignOut()}
          >
            {signingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </nav>
      </div>
    </header>
  );
}
