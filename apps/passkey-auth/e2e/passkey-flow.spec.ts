import { expect, test, type CDPSession, type Page } from '@playwright/test';

async function attachVirtualAuthenticator(
  page: Page,
  options?: { isUserVerified?: boolean },
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: options?.isUserVerified ?? true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

test.describe.serial('Passkey Auth End-to-End (WebAuthn Virtual Authenticator)', () => {
  test('redirects unauthenticated visitors on /account to /signin and reports healthy DB', async ({
    page,
    request,
  }) => {
    const cspViolations: string[] = [];
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        (window as unknown as { __cspViolations?: string[] }).__cspViolations ??= [];
        (window as unknown as { __cspViolations: string[] }).__cspViolations.push(
          `${e.effectiveDirective}:${e.blockedURI}`,
        );
      });
    });

    const health = await request.get('/api/health');
    expect(health.status()).toBe(200);
    const healthJson = (await health.json()) as {
      status: string;
      checks: { env: string; database: string };
    };
    expect(healthJson.status).toBe('ok');
    expect(healthJson.checks.database).toBe('connected');

    const ready = await request.get('/api/ready');
    expect(ready.status()).toBe(200);
    const readyJson = (await ready.json()) as {
      status: string;
      checks: { env: string; database: string; schema: string };
    };
    expect(readyJson.status).toBe('ready');
    expect(readyJson.checks.schema).toBe('ready');

    const crossSiteLogout = await request.post('/api/auth/logout', {
      headers: { origin: 'https://evil.example.com' },
    });
    expect(crossSiteLogout.status()).toBe(403);

    const signinRes = await page.goto('/signin');
    expect(signinRes).not.toBeNull();
    const headers = signinRes!.headers();
    expect(headers['content-security-policy']).toMatch(
      /script-src 'self' 'nonce-[^']+' 'strict-dynamic'/,
    );
    expect(headers['content-security-policy']).not.toMatch(/script-src[^;]*'unsafe-inline'/);
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['cross-origin-opener-policy']).toBe('same-origin');

    await page.goto('/account');
    await expect(page).toHaveURL(/\/signin$/);
    await expect(
      page.getByRole('heading', { name: 'Sign in with a passkey', level: 1 }),
    ).toBeVisible();

    const violations = await page.evaluate(
      () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
    );
    expect([...cspViolations, ...violations]).toEqual([]);
  });

  test('completes full account creation, passwordless login, protected account view, reload, and logout', async ({
    page,
  }) => {
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page);

    try {
      // 1. Account Creation on /register
      await page.goto('/register');
      await page.getByLabel(/Email address/i).fill('E2E.Alice@Example.COM');
      await page.getByLabel(/Display name/i).fill('Alice E2E');
      await page.getByLabel(/Passkey label/i).fill('Chrome Virtual Key');

      const verifyResPromise = page.waitForResponse(
        (res) =>
          res.url().includes('/api/auth/register/verify') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: /Create account with passkey/i }).click();
      const verifyRes = await verifyResPromise;
      expect(verifyRes.status()).toBe(201);

      // Stays on /register until confirmed server session via sign-in
      await expect(page).toHaveURL(/\/register$/);
      const statusBanner = page.getByRole('status');
      await expect(statusBanner).toContainText('Passkey account created');
      await expect(statusBanner).toContainText('Chrome Virtual Key');
      await expect(statusBanner).toContainText('e2e.alice@example.com');

      const bodyTextAfterRegister = await page.locator('main').innerText();
      expect(bodyTextAfterRegister).not.toMatch(
        /BEGIN PUBLIC KEY|SELECT\s+[\w*"`]+\s+FROM\b|INSERT\s+INTO\b|at\s+\w+\s*\(/i,
      );

      // 2. Passwordless Discoverable Sign-In on /signin
      await page.getByRole('link', { name: /Continue to sign in/i }).click();
      await expect(page).toHaveURL(/\/signin$/);

      const loginVerifyPromise = page.waitForResponse(
        (res) => res.url().includes('/api/auth/login/verify') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: 'Use a passkey' }).click();
      const loginVerifyRes = await loginVerifyPromise;
      expect(loginVerifyRes.status()).toBe(200);

      // Redirects to protected /account only after confirmed server session
      await expect(page).toHaveURL(/\/account$/);
      await expect(
        page.getByRole('heading', { name: 'Welcome, Alice E2E', level: 1 }),
      ).toBeVisible();
      await expect(page.locator('main')).toContainText('e2e.alice@example.com');
      await expect(page.locator('main')).toContainText('Chrome Virtual Key');
      await expect(page.locator('main')).toContainText('LOGIN_SUCCESS');
      await expect(page.locator('main')).toContainText('ACCOUNT_CREATED');

      // Verify HttpOnly session cookie & zero localStorage/sessionStorage auth tokens
      const browserCookies = await page.context().cookies();
      const sessionCookie = browserCookies.find((c) => c.name === 'passkey_session');
      expect(sessionCookie).toBeDefined();
      expect(sessionCookie?.httpOnly).toBe(true);
      expect(sessionCookie?.sameSite).toBe('Lax');

      const clientStorageState = await page.evaluate(() => ({
        docCookie: document.cookie,
        localKeys: Object.keys(window.localStorage),
        sessionKeys: Object.keys(window.sessionStorage),
      }));
      expect(clientStorageState.docCookie).not.toContain('passkey_session');
      expect(clientStorageState.localKeys).toEqual([]);
      expect(clientStorageState.sessionKeys).toEqual([]);

      // Reload /account to confirm server-derived session persists across reloads
      await page.reload();
      await expect(page).toHaveURL(/\/account$/);
      await expect(
        page.getByRole('heading', { name: 'Welcome, Alice E2E', level: 1 }),
      ).toBeVisible();

      // 3. Logout revokes session & blocks /account
      const logoutPromise = page.waitForResponse(
        (res) => res.url().includes('/api/auth/logout') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: 'Sign out' }).click();
      const logoutRes = await logoutPromise;
      expect(logoutRes.status()).toBe(200);

      await expect(page).toHaveURL(/\/signin$/);
      await page.goto('/account');
      await expect(page).toHaveURL(/\/signin$/);
    } finally {
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    }
  });

  test('rejects invalid ceremonies (tampered login signature and missing UV on registration)', async ({
    page,
  }) => {
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page);

    try {
      // First create an account so the virtual authenticator holds a real discoverable credential
      await page.goto('/register');
      await page.getByLabel(/Email address/i).fill('invalid.ceremony@example.com');
      await page.getByLabel(/Display name/i).fill('Invalid Ceremony Test');
      await page.getByRole('button', { name: /Create account with passkey/i }).click();
      await expect(page.getByRole('status')).toContainText('Passkey account created');

      // 1. Tampered assertion signature on /signin must be rejected by server
      await page.goto('/signin');
      await page.route('**/api/auth/login/verify', async (route) => {
        const postData = route.request().postDataJSON() as {
          challengeId: string;
          response: { response: { signature: string } };
        };
        const sig = postData.response.response.signature;
        const flipped = (sig.startsWith('A') ? 'B' : 'A') + sig.slice(1);
        postData.response.response.signature = flipped;
        await route.continue({
          postData: JSON.stringify(postData),
        });
      });

      const failedLoginPromise = page.waitForResponse(
        (res) => res.url().includes('/api/auth/login/verify') && res.request().method() === 'POST',
      );
      await page.getByRole('button', { name: 'Use a passkey' }).click();
      const failedLoginRes = await failedLoginPromise;
      expect(failedLoginRes.status()).toBe(401);

      const loginAlert = page.locator('main').getByRole('alert');
      await expect(loginAlert).toBeVisible();
      await expect(loginAlert).toContainText('Sign-in could not be verified');
      await expect(page).toHaveURL(/\/signin$/);

      await page.unroute('**/api/auth/login/verify');

      // Confirm no session was granted
      await page.goto('/account');
      await expect(page).toHaveURL(/\/signin$/);

      // 2. Missing User Verification (UV=false) on /register must be rejected
      await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
      await page.goto('/register');
      await page.getByLabel(/Email address/i).fill('uv.missing@example.com');
      await page.getByLabel(/Display name/i).fill('UV Missing');
      await page.getByRole('button', { name: /Create account with passkey/i }).click();

      const regAlert = page.locator('main').getByRole('alert');
      await expect(regAlert).toBeVisible();
      const alertText = await regAlert.innerText();
      expect(alertText).not.toMatch(/SELECT\s+[\w*"`]+\s+FROM\b|INSERT\s+INTO\b|stack|TypeError/i);
    } finally {
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    }
  });
});
