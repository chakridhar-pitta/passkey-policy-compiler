import fs from 'node:fs';
import path from 'node:path';
import { defineConfig } from '@playwright/test';

const pgliteDir = path.resolve('.next', 'e2e-pglite-db');
const artifactDir = path.resolve('.next', 'e2e-artifacts');
const repoRoot = path.resolve('..', '..');
const nativeBinPath = path.join(
  repoRoot,
  process.platform === 'win32' ? 'policy_compiler.exe' : 'policy_compiler',
);
const nativeDataDir = path.join(repoRoot, 'data');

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

if (process.env.TEST_WORKER_INDEX === undefined) {
  fs.rmSync(pgliteDir, { recursive: true, force: true });
  fs.rmSync(artifactDir, { recursive: true, force: true });
}

export default defineConfig({
  testDir: './e2e',
  testIgnore: /full-stack-passkey\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  reporter: 'list',
  use: {
    baseURL: 'http://localhost:3102',
    channel: 'chrome',
    headless: true,
    trace: 'retain-on-failure',
    launchOptions: {
      args: ['--proxy-bypass-list=localhost;127.0.0.1;<-loopback>'],
    },
  },
  webServer: {
    command: 'node e2e/seed-and-serve.mjs',
    port: 3102,
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      NODE_ENV: 'test',
      AUTH_ORIGIN: 'http://localhost:3102',
      AUTH_ALLOWED_ORIGINS: 'http://localhost:3102',
      DATABASE_URL: 'postgresql://passkey_auth:passkey_auth_dev_only@localhost:5432/passkey_auth',
      ARTIFACT_SIGNING_SECRET: 'e2e-compiler-signing-secret-0123456789abcdef',
      AUDIT_HASH_KEY: 'e2e-compiler-audit-key-fedcba9876543210',
      COMPILER_STORAGE_DIR: artifactDir,
      COMPILER_TEST_PGLITE_DIR: pgliteDir,
      COMPILER_BIN_PATH: nativeBinPath,
      COMPILER_DATA_DIR: nativeDataDir,
      SESSION_IDLE_TTL_SECONDS: '900',
      SESSION_ABSOLUTE_TTL_SECONDS: '3600',
      RECENT_PASSKEY_MAX_AGE_SECONDS: '300',
    },
  },
});
