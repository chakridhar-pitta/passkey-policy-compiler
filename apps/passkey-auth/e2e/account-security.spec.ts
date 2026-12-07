import { expect, test, type CDPSession, type Page } from '@playwright/test';

async function attachVirtualAuthenticator(
  page: Page,
  options?: { transport?: 'usb' | 'nfc' | 'ble' | 'cable' | 'internal'; isUserVerified?: boolean },
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: options?.transport ?? 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: options?.isUserVerified ?? true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

test.describe
  .serial('Account Security & Recovery End-to-End (WebAuthn Virtual Authenticator)', () => {
  test('supports passkey management, step-up verification, single-display recovery codes, multi-session revocation, and recovery re-enrollment', async ({
    browser,
    page,
    request,
  }) => {
    test.setTimeout(90_000);
    // Warm up cold Next.js server & PGlite schema migration before WebAuthn ceremony assertions.
    await expect
      .poll(async () => (await request.get('/api/health')).status(), { timeout: 20_000 })
      .toBe(200);

    const email = `sec.alice.${Date.now()}@example.com`;
    const { cdp: cdp1, authenticatorId: auth1 } = await attachVirtualAuthenticator(page, {
      transport: 'internal',
    });

    let cdp2: CDPSession | null = null;
    let auth2: string | null = null;

    try {
      // 1. Register and sign in as sec.alice
      await page.goto('/register');
      await page.getByLabel(/Email address/i).fill(email);
      await page.getByLabel(/Display name/i).fill('Security Alice');
      await page.getByLabel(/Passkey label/i).fill('Primary Laptop');
      await page.getByRole('button', { name: /Create account with passkey/i }).click();
      await expect(page.getByRole('status')).toContainText('Passkey account created', {
        timeout: 15_000,
      });

      await page.getByRole('link', { name: /Continue to sign in/i }).click();
      await page.getByRole('button', { name: 'Use a passkey' }).click();
      await expect(page).toHaveURL(/\/account$/);

      // Confirm /api/credentials hides raw WebAuthn credentialId and publicKey
      const credsApiRes = await page.request.get('/api/credentials');
      expect(credsApiRes.status()).toBe(200);
      const credsJson = (await credsApiRes.json()) as {
        credentials: Record<string, unknown>[];
      };
      expect(credsJson.credentials.length).toBe(1);
      expect(credsJson.credentials[0]).not.toHaveProperty('credentialId');
      expect(credsJson.credentials[0]).not.toHaveProperty('publicKey');
      expect(credsJson.credentials[0]?.friendlyName).toBe('Primary Laptop');

      // 2. Rename passkey cleanly and verify persistence across reload
      await page.getByRole('button', { name: 'Rename passkey Primary Laptop' }).click();
      await page.getByLabel(/New name/i).fill('Work MacBook Touch ID');
      await page.getByRole('button', { name: 'Save name' }).click();
      await expect(page.getByRole('status')).toContainText('Work MacBook Touch ID');
      await page.reload();
      await expect(page.locator('main')).toContainText('Work MacBook Touch ID');

      // 3. Attempting to remove the final passkey before recovery codes exist must fail (409)
      const blockedDeletePromise = page.waitForResponse(
        (res) => res.url().includes('/api/credentials/') && res.request().method() === 'DELETE',
      );
      await page.getByRole('button', { name: 'Remove passkey Work MacBook Touch ID' }).click();
      const blockedDeleteRes = await blockedDeletePromise;
      expect(blockedDeleteRes.status()).toBe(409);
      await expect(page.locator('main').getByRole('alert')).toContainText(
        /final passkey unless active one-time recovery codes exist/i,
      );

      // 4. Generate one-time recovery codes (forces fresh passkey step-up assertion + displays once)
      const stepUpPromise = page.waitForResponse(
        (res) =>
          res.url().includes('/api/auth/step-up/verify') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Verify passkey & generate recovery codes/i }).click();
      expect((await stepUpPromise).status()).toBe(200);

      const vault = page.getByRole('region', { name: /One-time recovery codes/i });
      await expect(vault).toBeVisible();
      const codeItems = vault.locator('.recovery-code-item');
      expect(await codeItems.count()).toBe(10);
      const firstRecoveryCode = (await codeItems.nth(0).innerText()).trim();
      const secondRecoveryCode = (await codeItems.nth(1).innerText()).trim();
      expect(firstRecoveryCode).toMatch(/^[A-Z2-9]{5}-[A-Z2-9]{5}-[A-Z2-9]{5}-[A-Z2-9]{5}$/);

      // Export credential #1 with its latest signCount before detaching auth1 for USB key enrollment
      const { credentials: cdpCreds } = await cdp1.send('WebAuthn.getCredentials', {
        authenticatorId: auth1,
      });
      expect(cdpCreds.length).toBe(1);
      const primaryVirtualCred = cdpCreds[0]!;

      // Reload confirms single-display guarantee: plaintext vault disappears while count stays 10
      await page.reload();
      await expect(page.getByRole('region', { name: /One-time recovery codes/i })).toHaveCount(0);
      await expect(page.getByTestId('recovery-remaining-count')).toHaveText('10');

      // 5. Add a second passkey on a separate virtual authenticator (USB) while auth1 is detached
      await cdp1.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: auth1 });
      const addedAuth = await attachVirtualAuthenticator(page, { transport: 'usb' });
      cdp2 = addedAuth.cdp;
      auth2 = addedAuth.authenticatorId;

      await page.getByLabel(/New passkey label/i).fill('Backup USB Key');
      const addVerifyPromise = page.waitForResponse(
        (res) =>
          res.url().includes('/api/credentials/register/verify') &&
          res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Add another passkey/i }).click();
      expect((await addVerifyPromise).status()).toBe(201);
      await expect(page.locator('main')).toContainText('Backup USB Key');
      await expect(page.locator('main')).toContainText('Work MacBook Touch ID');

      // 6. Open second browser context with Session B using credential #1,
      // then revoke all other sessions in Context A -> Context B invalidated, Context A stays active
      const contextB = await browser.newContext();
      const pageB = await contextB.newPage();
      const virtualB = await attachVirtualAuthenticator(pageB, { transport: 'internal' });
      await virtualB.cdp.send('WebAuthn.addCredential', {
        authenticatorId: virtualB.authenticatorId,
        credential: primaryVirtualCred,
      });
      await pageB.goto('/signin');
      await pageB.getByRole('button', { name: 'Use a passkey' }).click();
      await expect(pageB).toHaveURL(/\/account$/);

      const logoutAllPromise = page.waitForResponse(
        (res) => res.url().includes('/api/auth/logout-all') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Revoke all other sessions/i }).click();
      const logoutAllRes = await logoutAllPromise;
      expect(logoutAllRes.status()).toBe(200);
      const logoutAllJson = (await logoutAllRes.json()) as { revokedCount: number };
      expect(logoutAllJson.revokedCount).toBeGreaterThanOrEqual(1);

      await pageB.reload();
      await expect(pageB).toHaveURL(/\/signin$/);
      await contextB.close();

      // 8. Remove both passkeys cleanly (second one is final, permitted because recovery codes exist!)
      await page.getByRole('button', { name: 'Remove passkey Work MacBook Touch ID' }).click();
      await expect(page.getByRole('status')).toContainText('1 active passkey remains');

      await page.getByRole('button', { name: 'Remove passkey Backup USB Key' }).click();
      await expect(page.getByRole('status')).toContainText('0 active passkeys remain');

      // Verify recent audit log section renders key events
      await expect(page.locator('main')).toContainText('RECOVERY_CODES_GENERATED');
      await expect(page.locator('main')).toContainText('SESSIONS_REVOKED_OTHERS');
      await expect(page.locator('main')).toContainText('PASSKEY_REMOVED');

      // 9. Account recovery via /recover: requires new passkey enrollment, revokes Context A's session,
      // burns recovery code (replay rejected), and lands user on /account
      const recoverContext = await browser.newContext();
      const recoverPage = await recoverContext.newPage();
      const virtualRecover = await attachVirtualAuthenticator(recoverPage, {
        transport: 'internal',
      });

      await recoverPage.goto('/recover');
      await recoverPage.getByLabel(/Account email address/i).fill(email);
      await recoverPage.getByLabel(/One-time recovery code/i).fill(firstRecoveryCode);
      await recoverPage.getByLabel(/New passkey label/i).fill('Recovery Replacement Key');

      const redeemVerifyPromise = recoverPage.waitForResponse(
        (res) =>
          res.url().includes('/api/recovery/redeem/verify') && res.request().method() === 'POST',
      );
      await recoverPage.getByRole('button', { name: /Verify code & enroll new passkey/i }).click();
      expect((await redeemVerifyPromise).status()).toBe(200);

      await expect(recoverPage).toHaveURL(/\/account$/);
      await expect(recoverPage.getByTestId('recovery-remaining-count')).toHaveText('9');
      await expect(recoverPage.locator('main')).toContainText('Recovery Replacement Key');
      await expect(recoverPage.locator('main')).toContainText('RECOVERY_REDEEMED');

      // Context A's prior session was revoked atomically during recovery redemption
      await page.goto('/account');
      await expect(page).toHaveURL(/\/signin$/);

      // Replaying the used recovery code fails cleanly with generic 401 alert
      await recoverPage.getByRole('button', { name: 'Sign out' }).click();
      await expect(recoverPage).toHaveURL(/\/signin$/);
      await recoverPage.goto('/recover');
      await recoverPage.getByLabel(/Account email address/i).fill(email);
      await recoverPage.getByLabel(/One-time recovery code/i).fill(firstRecoveryCode);
      await recoverPage.getByRole('button', { name: /Verify code & enroll new passkey/i }).click();
      await expect(recoverPage.locator('main').getByRole('alert')).toContainText(
        /could not be verified/i,
      );

      // Clean up recovery code usage variable lint check by confirming second unused code stays unused
      expect(secondRecoveryCode).not.toEqual(firstRecoveryCode);

      await virtualRecover.cdp.send('WebAuthn.removeVirtualAuthenticator', {
        authenticatorId: virtualRecover.authenticatorId,
      });
      await recoverContext.close();
    } finally {
      if (cdp2 && auth2) {
        await cdp2
          .send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: auth2 })
          .catch(() => {});
      } else {
        await cdp1
          .send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: auth1 })
          .catch(() => {});
      }
    }
  });
});
