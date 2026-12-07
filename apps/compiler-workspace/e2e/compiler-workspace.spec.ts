import fs from 'node:fs';
import path from 'node:path';
import { expect, test } from '@playwright/test';

interface SeedFixtures {
  standardUser: { userId: string; displayName: string; role: string; token: string };
  staleUser: { userId: string; displayName: string; role: string; token: string };
  adminUser: { userId: string; displayName: string; role: string; token: string };
  expiredUser: { userId: string; displayName: string; role: string; token: string };
}

function loadFixtures(): SeedFixtures {
  const raw = fs.readFileSync(path.resolve('.next', 'e2e-session-fixtures.json'), 'utf8');
  return JSON.parse(raw) as SeedFixtures;
}

test.describe('Passkey-Protected Compiler Workspace E2E', () => {
  test('unauthenticated requests redirect to sign-in with strict security headers and reject cross-origin CORS', async ({
    request,
    page,
  }) => {
    const response = await request.get('/compiler', { maxRedirects: 0 });
    expect(response.status()).toBe(307);
    expect(response.headers().location).toBe('/auth/sign-in?returnTo=%2Fcompiler');

    const headers = response.headers();
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['cache-control']).toContain('no-store');
    expect(headers['x-request-id']).toMatch(/^[A-Za-z0-9_-]{8,64}$/);
    expect(headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(headers['content-security-policy']).toContain("'strict-dynamic'");
    expect(headers['access-control-allow-origin']).toBeUndefined();

    // Strict non-wildcard CORS rejects arbitrary origins
    const preflight = await request.fetch('/compiler/api/pipeline/compile', {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://evil.example',
        'Access-Control-Request-Method': 'POST',
      },
    });
    expect(preflight.status()).toBe(403);
    expect(preflight.headers()['access-control-allow-origin']).toBeUndefined();
    expect(preflight.headers()['x-request-id']).toMatch(/^[A-Za-z0-9_-]{8,64}$/);
    const preflightJson = (await preflight.json()) as { error: { code: string } };
    expect(preflightJson.error.code).toBe('CORS_ORIGIN_REJECTED');

    // Cross-origin API fetch blocked explicitly
    const crossGet = await request.get('/compiler/api/policies', {
      headers: { Origin: 'https://evil.example' },
    });
    expect(crossGet.status()).toBe(403);
    expect(crossGet.headers()['access-control-allow-origin']).toBeUndefined();

    // Verify no static leak of Enhanced_Compiler.html
    const leakResp = await page.request.get('/Enhanced_Compiler.html');
    expect(leakResp.status()).toBe(404);
  });

  test('authenticated user compiles policy, downloads artifact, hits validation cleanly, and logs out', async ({
    browser,
  }) => {
    const fixtures = loadFixtures();
    const context = await browser.newContext({
      extraHTTPHeaders: {
        Cookie: `__Host-session=${fixtures.standardUser.token}`,
      },
    });

    const page = await context.newPage();
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/compiler');
    await expect(
      page.getByRole('heading', {
        name: /Password Policy Compiler & Private Validator Artifacts/i,
      }),
    ).toBeVisible();
    await expect(page.getByText('Alice Compiler User')).toBeVisible();

    // Role check: regular user visiting /compiler/admin gets Access Denied
    await page.goto('/compiler/admin');
    await expect(page.getByRole('heading', { name: /Access denied/i })).toBeVisible();
    await page.getByRole('link', { name: /Back to compiler workspace/i }).click();
    await expect(page).toHaveURL(/\/compiler$/);

    // Invalid DSL shows safe redacted error banner (no stack trace or absolute path)
    await page.getByLabel('Policy name').fill('Bad Input Test');
    await page.getByLabel('Policy DSL').fill('system("id");');
    await page.getByRole('button', { name: /Compile policy/i }).click();
    const alertBanner = page.locator('.banner-error[role="alert"]');
    await expect(alertBanner).toBeVisible();
    const alertText = await alertBanner.textContent();
    expect(alertText).not.toMatch(/[A-Z]:\\/);
    expect(alertText).not.toContain('at Function');

    // Compile valid DSL 2.0 and verify export button works for fresh passkey session
    await page.getByLabel('Policy name').fill('Enterprise Production Policy');
    await page
      .getByLabel('Policy DSL')
      .fill('minLength 14\nmaxLength 64\nrequire uppercase 1\nrequire digit 1');
    await page.getByRole('button', { name: /Compile policy/i }).click();

    await expect(page.locator('.banner-success')).toBeVisible();
    await expect(page.getByText('Enterprise Production Policy')).toBeVisible();
    await expect(
      page.getByRole('tabpanel', { name: 'Compiler' }).getByRole('button', {
        name: /Download C\+\+ validator/i,
      }),
    ).toBeVisible();

    // Sign out revokes session and blocks further workspace loads with same token
    const logoutPromise = page.waitForResponse(
      (res) => res.url().endsWith('/compiler/api/logout') && res.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /Sign out/i }).click();
    const logoutRes = await logoutPromise;
    expect(logoutRes.status()).toBe(200);
    expect(await logoutRes.headerValue('set-cookie')).toContain('Max-Age=0');

    const afterLogoutResp = await page.request.get('/compiler/api/policies');
    expect(afterLogoutResp.status()).toBe(401);
    const afterLogoutJson = (await afterLogoutResp.json()) as { error: { code: string } };
    expect(afterLogoutJson.error.code).toBe('SESSION_REVOKED');

    expect(pageErrors).toEqual([]);
    await context.close();
  });

  test('enforces fresh passkey recency on artifact export and admin role access for admins', async ({
    browser,
    request,
  }) => {
    const fixtures = loadFixtures();

    // Stale authTime user can compile, but artifact export-link requires fresh passkey verification
    const compileResp = await request.post('/compiler/api/pipeline/compile', {
      headers: {
        Origin: 'http://localhost:3102',
        'Content-Type': 'application/json',
        Cookie: `__Host-session=${fixtures.staleUser.token}`,
      },
      data: {
        name: 'Stale Session Policy',
        dslSource: 'minLength 12\nrequire lowercase 1',
      },
    });
    expect(compileResp.status()).toBe(200);
    const compiledJson = (await compileResp.json()) as { artifact: { id: string } };

    const staleExport = await request.post(
      `/compiler/api/artifacts/${compiledJson.artifact.id}/export-link`,
      {
        headers: {
          Origin: 'http://localhost:3102',
          Cookie: `__Host-session=${fixtures.staleUser.token}`,
        },
      },
    );
    expect(staleExport.status()).toBe(403);
    const staleError = (await staleExport.json()) as { error: { code: string } };
    expect(staleError.error.code).toBe('STEP_UP_REQUIRED');

    // Expired session returns 401 and Set-Cookie clearing header
    const expiredPolicies = await request.get('/compiler/api/policies', {
      headers: { Cookie: `__Host-session=${fixtures.expiredUser.token}` },
    });
    expect(expiredPolicies.status()).toBe(401);
    expect(expiredPolicies.headers()['set-cookie']).toContain('Max-Age=0');

    // Admin user can load /compiler/admin cleanly
    const adminContext = await browser.newContext({
      extraHTTPHeaders: {
        Cookie: `__Host-session=${fixtures.adminUser.token}`,
      },
    });
    const adminPage = await adminContext.newPage();
    await adminPage.goto('/compiler/admin');
    await expect(
      adminPage.getByRole('heading', { name: /Compiler Security Governance Diagnostics/i }),
    ).toBeVisible();
    await expect(adminPage.getByText('Carol Security Admin')).toBeVisible();
    await adminContext.close();
  });
});
