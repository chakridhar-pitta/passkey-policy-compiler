import { expect, test, type CDPSession, type Page } from '@playwright/test';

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
  test('registers passkey, signs in, compiles DSL 2.0, evaluates password, runs simulate-attacks, and deletes run', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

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
      expect(pageErrors).toEqual([]);
    } finally {
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    }
  });
});
