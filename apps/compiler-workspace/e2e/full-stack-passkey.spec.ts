import fs from 'node:fs';
import path from 'node:path';
import { expect, test, type CDPSession, type Page } from '@playwright/test';

const SCREENSHOTS_DIR = path.resolve(process.cwd(), '..', '..', 'docs', 'screenshots');

async function expectNoHorizontalOverflow(page: Page, contextLabel: string): Promise<void> {
  const overflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    overflow.scrollWidth,
    `${contextLabel}: scrollWidth (${overflow.scrollWidth}) > innerWidth (${overflow.innerWidth})`,
  ).toBeLessThanOrEqual(overflow.innerWidth);
}

async function attachVirtualAuthenticator(page: Page): Promise<{
  cdp: CDPSession;
  authenticatorId: string;
}> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

test.describe('Full-Stack Passkey + Compiler Workspace E2E (Virtual Authenticator)', () => {
  test('registers passkey, signs in, compiles DSL 2.0, verifies Logs tabs + screenshots, evaluates password, runs simulate-attacks, and deletes run', async ({
    page,
  }) => {
    test.setTimeout(120_000);
    fs.mkdirSync(SCREENSHOTS_DIR, { recursive: true });
    await page.setViewportSize({ width: 1280, height: 800 });

    const pageErrors: string[] = [];
    const consoleErrors: string[] = [];
    const unexpected404s: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (res) => {
      if (res.status() === 404) {
        const url = res.url();
        if (!url.endsWith('/favicon.ico') && !url.endsWith('/stages/attacks')) {
          unexpected404s.push(url);
        }
      }
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (!text.includes('status of 404')) {
          consoleErrors.push(text);
        }
      }
    });

    const uniqueHandle = `e2e.step12.${Date.now()}@example.com`;
    const policyTitle = `E2E Policy ${Date.now()}`;
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page);

    try {
      // 1. Register new passkey on passkey-auth (/register)
      await page.goto('/register');
      await page.getByLabel(/Email address/i).fill(uniqueHandle);
      await page.getByLabel(/Display name/i).fill('Step12 E2E User');
      await page.getByLabel(/Passkey label/i).fill('Playwright Virtual Key');

      const regVerifyPromise = page.waitForResponse(
        (res) => res.url().includes('/api/auth/register/verify') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Create account with passkey/i }).click();
      const regVerifyRes = await regVerifyPromise;
      expect(regVerifyRes.status()).toBe(201);
      await expect(page.getByRole('status')).toContainText('Passkey account created');

      // 2. Sign in with discoverable passkey (/signin -> /account)
      await page.getByRole('link', { name: /Continue to sign in/i }).click();
      await expect(page).toHaveURL(/\/signin$/);

      const loginVerifyPromise = page.waitForResponse(
        (res) => res.url().includes('/api/auth/login/verify') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: 'Use a passkey' }).click();
      const loginVerifyRes = await loginVerifyPromise;
      expect(loginVerifyRes.status()).toBe(200);
      await expect(page).toHaveURL(/\/account$/);

      // 3. Navigate to /compiler and compile a DSL 2.0 policy
      await page.goto('/compiler');
      await expect(
        page.getByRole('heading', {
          name: /Password Policy Compiler & Private Validator Artifacts/i,
        }),
      ).toBeVisible();

      await page.getByLabel('Policy name').fill(policyTitle);
      const compilePromise = page.waitForResponse(
        (res) =>
          res.url().includes('/compiler/api/pipeline/compile') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Compile policy/i }).click();
      const compileRes = await compilePromise;
      expect(compileRes.status()).toBe(200);
      await expect(page.locator('.banner-success')).toContainText('COMPILED (All 8 stages passed)');

      // 3b. Inspect all 4 redesigned Logs sub-tabs at 1280px & 768px + capture screenshots
      await page.locator('#tab-logs').click();
      const telemetryPanel = page.locator('#subpanel-telemetry-diagnostics');
      await expect(telemetryPanel.locator('.logs-kpi-grid')).toBeVisible();
      await page.locator('#panel-logs').scrollIntoViewIfNeeded();
      await expectNoHorizontalOverflow(page, 'Telemetry 1280px');
      await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'logs-telemetry.png') });

      const allTelemetryRows = telemetryPanel.locator('.logs-table tbody tr');
      const initialRowCount = await allTelemetryRows.count();
      expect(initialRowCount).toBeGreaterThan(2);

      await telemetryPanel.getByRole('button', { name: /Issues only/i }).click();
      const issueRowCount = await allTelemetryRows.count();
      expect(issueRowCount).toBeGreaterThan(0);
      expect(issueRowCount).toBeLessThan(initialRowCount);

      await telemetryPanel.getByRole('button', { name: /^All \(/i }).click();
      await expect(allTelemetryRows).toHaveCount(initialRowCount);

      const telemetrySearch = telemetryPanel.getByLabel('Search telemetry diagnostics');
      await telemetrySearch.fill('AGENT-01-LEXER');
      await expect(allTelemetryRows.first()).toContainText('AGENT-01-LEXER');
      expect(await allTelemetryRows.count()).toBeLessThan(initialRowCount);
      await telemetrySearch.fill('');
      await expect(allTelemetryRows).toHaveCount(initialRowCount);

      const showMoreBtn = telemetryPanel.getByRole('button', { name: 'Show more' }).first();
      await expect(showMoreBtn).toBeVisible();
      await showMoreBtn.click();
      await expect(telemetryPanel.getByRole('button', { name: 'Show less' }).first()).toBeVisible();

      // Tokens sub-tab
      await page.locator('#subtab-tokens').click();
      const tokensPanel = page.locator('#subpanel-tokens');
      await expect(tokensPanel.locator('.logs-token-stream .logs-token-chip').first()).toBeVisible();
      await page.locator('#panel-logs').scrollIntoViewIfNeeded();
      await expectNoHorizontalOverflow(page, 'Tokens 1280px');
      await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'logs-tokens.png') });

      await tokensPanel.getByRole('button', { name: /^Details \(/i }).click();
      await expect(tokensPanel.locator('.logs-table')).toBeVisible();
      const tokenRowCountAll = await tokensPanel.locator('.logs-table tbody tr').count();
      await tokensPanel.getByLabel('Filter by token type').selectOption('Number');
      const tokenRowCountNumber = await tokensPanel.locator('.logs-table tbody tr').count();
      expect(tokenRowCountNumber).toBeGreaterThan(0);
      expect(tokenRowCountNumber).toBeLessThan(tokenRowCountAll);

      // AST & IR sub-tab
      await page.locator('#subtab-ast-ir').click();
      const astIrPanel = page.locator('#subpanel-ast-ir');
      const astSvg = astIrPanel.locator('.logs-ast-svg');
      await expect(astSvg).toBeVisible();
      await expect(astIrPanel).toContainText('Intermediate representation');
      await page.locator('#panel-logs').scrollIntoViewIfNeeded();
      await expectNoHorizontalOverflow(page, 'AST & IR 1280px');
      await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'logs-ast-ir.png') });

      const initialTransform = await astSvg.evaluate((el) => (el as SVGElement).style.transform);
      await astIrPanel.getByRole('button', { name: 'Zoom in syntax tree' }).click();
      const zoomedInTransform = await astSvg.evaluate((el) => (el as SVGElement).style.transform);
      expect(zoomedInTransform).not.toBe(initialTransform);
      await astIrPanel.getByRole('button', { name: 'Zoom out syntax tree' }).click();
      const zoomedOutTransform = await astSvg.evaluate((el) => (el as SVGElement).style.transform);
      expect(zoomedOutTransform).not.toBe(zoomedInTransform);

      await astSvg.locator('g[data-interactive="true"]', { hasText: 'minLength 12' }).click();
      await expect(astIrPanel.locator('.logs-node-details')).toContainText('LengthConstraint');

      await astIrPanel.getByRole('button', { name: 'Outline' }).click();
      await expect(astIrPanel.getByRole('tree')).toBeVisible();
      await astIrPanel.getByRole('button', { name: 'Graph' }).click();
      await expect(astSvg).toBeVisible();

      // Automata sub-tab
      await page.locator('#subtab-automata').click();
      const automataPanel = page.locator('#subpanel-automata');
      await expect(automataPanel.locator('.logs-ast-svg')).toBeVisible();
      await expect(automataPanel).toContainText(/Showing 40 of \d+ states/);
      await page.locator('#panel-logs').scrollIntoViewIfNeeded();
      await expectNoHorizontalOverflow(page, 'Automata 1280px');
      await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'logs-automata.png') });

      const focusSelect = automataPanel.getByLabel('Focus state');
      const initialFocusBanner = await automataPanel.locator('.logs-dfa-focus-banner').textContent();
      await focusSelect.selectOption({ index: 1 });
      await expect(automataPanel.locator('.logs-dfa-focus-banner')).not.toHaveText(
        initialFocusBanner ?? '',
      );

      await automataPanel.getByRole('button', { name: /^Transition table \(/i }).click();
      await expect(automataPanel).toContainText('Page 1 of');
      await automataPanel.getByRole('button', { name: 'Next' }).click();
      await expect(automataPanel).toContainText('Page 2 of');

      // 768px tablet responsiveness check across Logs tabs
      await page.setViewportSize({ width: 768, height: 900 });
      await expectNoHorizontalOverflow(page, 'Automata 768px');
      await page.locator('#subtab-telemetry-diagnostics').click();
      await expectNoHorizontalOverflow(page, 'Telemetry 768px');
      await page.setViewportSize({ width: 1280, height: 800 });

      // 4. Evaluate a compliant password (input stays masked and clears after submit)
      await page.locator('#tab-password-test').click();
      await page.locator('#candidate-password').fill('MyStr0ng!Pass#99');
      const evaluatePromise = page.waitForResponse(
        (res) =>
          res.url().includes('/compiler/api/pipeline/evaluate') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Evaluate password/i }).click();
      const evaluateRes = await evaluatePromise;
      expect(evaluateRes.status()).toBe(200);
      await expect(page.locator('#panel-password-test .banner-success')).toContainText(
        'Verdict: ACCEPT',
      );
      await expect(page.locator('#candidate-password')).toHaveValue('');

      // 5. Run 28-case Attack Simulator (18 TP / 10 TN)
      await page.locator('#tab-attack-sim').click();
      const attackPromise = page.waitForResponse(
        (res) =>
          res.url().includes('/compiler/api/pipeline/simulate-attacks') &&
          res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Run 28-Case Attack Simulation/i }).click();
      const attackRes = await attackPromise;
      expect(attackRes.status()).toBe(200);
      await expect(page.locator('#panel-attack-sim')).toContainText('18 TP / 10 TN');
      await expect(page.locator('#panel-attack-sim')).toContainText('ATTACK-01');
      await expect(page.locator('#panel-attack-sim')).toContainText('BENIGN-01');

      // 6. Delete the compiled run from Pipeline Run History
      const historySection = page.locator('section', { hasText: 'Pipeline Run History' });
      const refreshBtn = historySection.getByRole('button', {
        name: /Load run history|Refresh run history/i,
      });
      await refreshBtn.click();

      const runRow = historySection.locator('tbody tr', { hasText: policyTitle }).first();
      await expect(runRow).toBeVisible();

      const deletePromise = page.waitForResponse(
        (res) =>
          res.url().includes('/compiler/api/pipeline/runs/') && res.request().method() === 'DELETE',
      );
      await runRow.getByRole('button', { name: /Delete run/i }).click();
      const deleteRes = await deletePromise;
      expect(deleteRes.status()).toBe(200);

      await expect(historySection.locator('tbody tr', { hasText: policyTitle })).toHaveCount(0);
      expect(unexpected404s).toEqual([]);
      expect(consoleErrors).toEqual([]);
      expect(pageErrors).toEqual([]);
    } finally {
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    }
  });
});
