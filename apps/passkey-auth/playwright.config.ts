import fs from 'node:fs';
import path from 'node:path';
import { defineConfig } from '@playwright/test';

const pgliteDir = path.resolve('.next', 'e2e-pglite-db');

// Ensure loopback requests to the local Next.js E2E server bypass any host HTTP proxy.
const existingNoProxy = process.env.NO_PROXY ?? process.env.no_proxy ?? '';
const noProxyList = Array.from(
  new Set([
    ...existingNoProxy
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean),
    'localhost',
    '127.0.0.1',
  ]),
).join(',');
process.env.NO_PROXY = noProxyList;
process.env.no_proxy = noProxyList;

// Reset isolated E2E PGlite state once in the Playwright coordinator process before launching webServer.
if (process.env.TEST_WORKER_INDEX === undefined) {
  fs.rmSync(pgliteDir, { recursive: true, force: true });
}

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  reporter: 'list',
  use: {
    baseURL: 'http://localhost:3100',
    channel: 'chrome',
    headless: true,
    trace: 'retain-on-failure',
    launchOptions: {
      args: ['--proxy-bypass-list=localhost;127.0.0.1;<-loopback>'],
    },
  },
  webServer: {
    command: 'pnpm exec next start -p 3100',
    port: 3100,
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      NODE_ENV: 'test',
      AUTH_ORIGIN: 'http://localhost:3100',
      AUTH_RP_ID: 'localhost',
      AUTH_RP_NAME: 'Keyguard Passkey E2E',
      DATABASE_URL: 'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth',
      RECOVERY_PEPPER: 'e2e-test-only-0123456789abcdef0123456789abcdef',
      AUDIT_HASH_KEY: 'e2e-test-only-fedcba9876543210fedcba9876543210',
      SESSION_IDLE_TTL_SECONDS: '900',
      SESSION_ABSOLUTE_TTL_SECONDS: '3600',
      PASSKEY_AUTH_TEST_PGLITE_DIR: pgliteDir,
    },
  },
});
