import { defineConfig } from '@playwright/test';

const existingNoProxy = process.env.NO_PROXY ?? process.env.no_proxy ?? '';
const noProxyList = Array.from(
  new Set([
    ...existingNoProxy
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean),
    'app.localtest.me',
    'localhost',
    '127.0.0.1',
  ]),
).join(',');
process.env.NO_PROXY = noProxyList;
process.env.no_proxy = noProxyList;

export default defineConfig({
  testDir: './e2e',
  testMatch: /full-stack-passkey\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  reporter: 'list',
  use: {
    baseURL: process.env.E2E_BASE_URL || 'https://app.localtest.me',
    ignoreHTTPSErrors: true,
    channel: 'chrome',
    headless: true,
    trace: 'retain-on-failure',
    launchOptions: {
      args: ['--proxy-bypass-list=app.localtest.me;localhost;127.0.0.1;<-loopback>'],
    },
  },
});
