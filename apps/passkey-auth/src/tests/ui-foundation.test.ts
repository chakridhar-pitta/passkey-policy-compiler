import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { WebAuthnError } from '@simplewebauthn/browser';
import {
  classifyBrowserCeremonyError,
  describePasskeyUiState,
  extractSafeErrorMessage,
  PASSKEY_PRIVACY_GUARANTEE,
  USE_A_PASSKEY_STEPS,
} from '../lib/ui/passkey-states.ts';

function collectFiles(dir: string): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const results: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

describe('Passkey UI Integration & Security Checks', () => {
  it('distinguishes unsupported device, cancellation, timeout, duplicate, network failure, and server failure', () => {
    const unsupported = describePasskeyUiState('unsupported', 'signin');
    const cancelled = describePasskeyUiState('cancelled', 'signin');
    const timeout = describePasskeyUiState('timeout', 'signin');
    const duplicate = describePasskeyUiState('duplicate', 'register');
    const network = describePasskeyUiState('network_error', 'signin');
    const serverError = describePasskeyUiState('server_error', 'signin');

    assert.equal(unsupported.tone, 'warning');
    assert.equal(cancelled.tone, 'info');
    assert.equal(timeout.tone, 'warning');
    assert.equal(duplicate.tone, 'warning');
    assert.equal(network.tone, 'error');
    assert.equal(serverError.tone, 'error');

    const titles = new Set([
      unsupported.title,
      cancelled.title,
      timeout.title,
      duplicate.title,
      network.title,
      serverError.title,
    ]);
    assert.equal(titles.size, 6);

    assert.equal(
      classifyBrowserCeremonyError(
        new WebAuthnError({
          message: 'The operation either timed out or was not allowed.',
          code: 'ERROR_CEREMONY_ABORTED',
          cause: new Error('timed out'),
        }),
      ),
      'timeout',
    );
    assert.equal(
      classifyBrowserCeremonyError(
        new WebAuthnError({
          message: 'User cancelled',
          code: 'ERROR_CEREMONY_ABORTED',
          cause: new Error('AbortError'),
        }),
      ),
      'cancelled',
    );
    assert.equal(
      classifyBrowserCeremonyError(
        new WebAuthnError({
          message: 'Already registered',
          code: 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED',
          cause: new Error('InvalidStateError'),
        }),
      ),
      'duplicate',
    );
    assert.equal(classifyBrowserCeremonyError(new TypeError('Failed to fetch')), 'network_error');
    assert.equal(
      extractSafeErrorMessage({ error: { message: 'Safe message' } }, 'Fallback'),
      'Safe message',
    );
    assert.equal(extractSafeErrorMessage(null, 'Fallback'), 'Fallback');
  });

  it('explains "Use a passkey" in plain language and enforces on-device biometric privacy', () => {
    assert(USE_A_PASSKEY_STEPS.some((s) => s.title.includes('Use a passkey')));
    assert.match(PASSKEY_PRIVACY_GUARANTEE, /no biometric data is ever sent/i);
    assert.match(PASSKEY_PRIVACY_GUARANTEE, /locally on your device/i);
  });

  it('wires registration, sign-in, session confirmation, and server-side /account protection safely', () => {
    const srcRoot = path.resolve(process.cwd(), 'src');
    const createView = fs.readFileSync(
      path.join(srcRoot, 'components', 'views', 'CreateAccountView.tsx'),
      'utf8',
    );
    const signInView = fs.readFileSync(
      path.join(srcRoot, 'components', 'views', 'SignInView.tsx'),
      'utf8',
    );
    const accountView = fs.readFileSync(
      path.join(srcRoot, 'components', 'views', 'AccountView.tsx'),
      'utf8',
    );
    const accountPage = fs.readFileSync(path.join(srcRoot, 'app', 'account', 'page.tsx'), 'utf8');

    assert(createView.includes('/api/auth/register/options'));
    assert(createView.includes('startRegistration'));
    assert(createView.includes('/api/auth/register/verify'));
    assert.equal(createView.includes("push('/account')"), false);

    assert(signInView.includes('/api/auth/login/options'));
    assert(signInView.includes('startAuthentication'));
    assert(signInView.includes('/api/auth/login/verify'));
    assert(signInView.includes('/api/auth/session'));
    assert(signInView.includes("router.push('/account')"));

    assert(accountView.includes('/api/auth/logout'));
    assert(accountView.includes('href="/compiler"'));
    assert(accountView.includes('Open Compiler Workspace'));
    assert(accountView.includes('/api/auth/logout-all'));
    assert(accountView.includes('/api/auth/step-up/options'));
    assert(accountView.includes('/api/credentials'));
    assert(accountView.includes('/api/recovery/codes/regenerate'));
    assert(accountPage.includes('getServerSession'));
    assert(accountPage.includes("redirect('/signin')"));

    const recoverView = fs.readFileSync(
      path.join(srcRoot, 'components', 'views', 'RecoverAccountView.tsx'),
      'utf8',
    );
    assert(recoverView.includes('/api/recovery/redeem/options'));
    assert(recoverView.includes('startRegistration'));
    assert(recoverView.includes('/api/recovery/redeem/verify'));

    const uiFiles = [
      ...collectFiles(path.join(srcRoot, 'components')),
      ...collectFiles(path.join(srcRoot, 'app')).filter(
        (f) => f.endsWith('page.tsx') || f.endsWith('layout.tsx'),
      ),
    ];
    const forbiddenBranding = /Enhanced_Compiler|NITW|Warangal|Bloom Filter|Leetspeak|Policy DSL/i;

    for (const file of uiFiles) {
      const content = fs.readFileSync(file, 'utf8');
      assert.equal(
        /\b(window\.)?(localStorage|sessionStorage)\s*\./.test(content),
        false,
        `UI file ${file} must not touch localStorage or sessionStorage`,
      );
      assert.equal(
        forbiddenBranding.test(content),
        false,
        `UI file ${file} must not contain copied compiler-studio branding`,
      );
    }
  });

  it('provides design tokens, light/dark color-scheme, focus-visible, responsive breakpoints, and reduced motion CSS', () => {
    const css = fs.readFileSync(path.resolve(process.cwd(), 'src', 'app', 'globals.css'), 'utf8');
    assert(css.includes('@layer reset, tokens, base, components, utilities;'));
    assert(css.includes('color-scheme: light dark;'));
    assert(css.includes('@media (prefers-color-scheme: dark)'));
    assert(css.includes('@media (prefers-reduced-motion: reduce)'));
    assert(css.includes('@media (forced-colors: active)'));
    assert(css.includes(':focus-visible'));
    assert(css.includes('@media (min-width: 44rem)'));
    assert(css.includes('@media (min-width: 64rem)'));
  });
});
