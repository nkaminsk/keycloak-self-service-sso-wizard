import { test, expect, password } from '../support/fixtures.js';
import { issuerPanel, openLink, wizardDraft, probe, sessionRequest } from '../support/ui.js';

test('master and delegated panels preserve realm/organization boundaries', async ({ page, browser, f }) => {
  await issuerPanel(page, f, true);
  await expect(page.getByRole('heading', { name: 'Connections', exact: true })).toBeVisible();
  await expect(page.getByRole('combobox', { name: 'Realm', exact: true })).toHaveValue(f.realm);
  const context = await browser.newContext();
  try {
    const delegated = await context.newPage();
    await issuerPanel(delegated, f);
    await delegated.getByTestId('create-link').click();
    const choices = delegated.getByRole('group', { name: 'Available organizations', exact: true });
    await expect(choices.getByRole('checkbox')).toHaveCount(1);
    await choices.getByRole('checkbox', { name: 'Acme', exact: true }).check();
    await expect(choices.getByRole('checkbox', { name: 'Acme', exact: true })).toBeChecked();
    await expect(delegated.getByRole('checkbox', { name: 'Realm Connection (no orgs)' })).toHaveCount(0);
    await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403, data: {
      organizationId: f.other.id, allowedProviderTypes: ['oidc'], expirationSeconds: 3600,
    } });
    await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403, data: {
      allowedProviderTypes: ['oidc'], expirationSeconds: 3600,
    } });
    await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { token: f.delegatedToken, status: 403 });
    await f.call(`${f.links}/targets?organizationId=${f.other.id}`, { token: f.delegatedToken, status: 403 });
  } finally { await context.close(); }
});

test('excluded OAuth client scope denies every administrative operation despite user FGAP', { tag: '@server' }, async ({ f }) => {
  const client = await f.client(f.realm, { clientId: 'restricted-client', protocol: 'openid-connect', enabled: true,
    publicClient: true, standardFlowEnabled: false, directAccessGrantsEnabled: true, fullScopeAllowed: false,
    defaultClientScopes: ['kc-admin-api'], optionalClientScopes: [] });
  const excluded = await f.loginToken(f.realm, 'issuer', password, client.clientId);
  const claims = JSON.parse(Buffer.from(excluded.split('.')[1], 'base64url'));
  expect(claims.scope.split(' ')).toContain('kc-admin-api');
  expect([].concat(claims.aud || [])).toContain(`${f.base}/admin/realms/${f.realm}`);
  expect(claims.realm_access?.roles || []).not.toContain('manage-idp-setup-links');
  // Native organization FGAP succeeds with the SAME token: this is not denial caused by missing org permission.
  await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}`, { token: excluded });
  const link = await f.issue();
  for (const suffix of ['', '/capabilities', '/organizations', `/targets?organizationId=${f.org.id}`]) {
    await f.call(f.links + suffix, { token: excluded, status: 403 });
  }
  await f.call(f.links, { method: 'POST', token: excluded, status: 403, data: {
    organizationId: f.org.id, allowedProviderTypes: ['oidc'], expirationSeconds: 3600,
  } });
  await f.call(`${f.links}/${link.id}`, { method: 'DELETE', token: excluded, status: 403 });
  await f.call(`/admin/realms/${f.realm}/clients/${client.id}/scope-mappings/realm`, {
    method: 'POST', status: 204, data: [f.role],
  });
  const allowed = await f.loginToken(f.realm, 'issuer', password, client.clientId);
  await f.call(`${f.links}/organizations`, { token: allowed });
  await f.call(`${f.links}/${link.id}`, { method: 'DELETE', token: allowed, status: 204 });
});

test('active-session takeover, absent cookie, CSRF and foreign-origin recovery fail closed', async ({ page, browser, f }) => {
  const link = await f.issue();
  const response = await page.goto(link.setupUrl);
  await expect(page.getByTestId('next')).toBeVisible();
  await expect(page).toHaveURL(`${f.wizard}?setup=${link.id}`);
  expect(response.headers()['cache-control']).toContain('no-store');
  expect(response.headers()['content-security-policy']).toContain("frame-ancestors 'none'");
  const cookie = (await page.context().cookies()).find(c => c.name.startsWith('kc_idp_setup_session_'));
  expect(cookie).toMatchObject({ httpOnly: true, sameSite: 'Lax' });
  const payload = { providerType: 'oidc', oidc: f.oidc };
  for (const options of [{ noCsrf: true }, { csrf: 'incorrect' }]) {
    expect((await sessionRequest(page, f, '/draft', payload, options)).status).toBe(404);
  }
  const foreign = await page.context().request.get(`${f.wizard}/session/bootstrap`, {
    headers: { 'X-IDP-Setup-Recover': '1', Origin: 'https://foreign.example', 'Sec-Fetch-Site': 'cross-site' },
  });
  expect(foreign.status()).toBe(404);
  expect(await f.providers()).toHaveLength(0);
  const separate = await browser.newContext();
  try {
    const replay = await separate.newPage();
    await replay.goto(link.setupUrl);
    await expect(replay.getByText('Setup unavailable', { exact: true })).toBeVisible();
    await expect(replay).toHaveURL(f.wizard);
    await replay.goto(f.wizard);
    await expect(replay.getByText('Setup unavailable', { exact: true })).toBeVisible();
  } finally { await separate.close(); }
});

test('Vault references are rejected before create or rotation can persist a draft', async ({ page, browser, f }) => {
  await openLink(page, await f.issue());
  for (const secret of ['${vault.other_connection}', ' \t${vault.secret}\r\n', JSON.parse('"\\u0024{vault.secret}"')]) {
    const result = await sessionRequest(page, f, '/draft', { providerType: 'oidc',
      oidc: { ...f.oidc, clientSecret: secret } });
    expect(result).toMatchObject({ status: 400, body: { error: 'invalid_client_secret' } });
    expect(JSON.stringify(result.body)).not.toContain(secret);
    expect(await f.providers()).toHaveLength(0);
  }
  const targetData = { alias: 'existing-oidc', providerId: 'oidc', enabled: true, config: { ...f.oidc } };
  await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201, data: targetData });
  const target = (await f.providers())[0];
  const link = await f.call(f.links, { method: 'POST', status: 201, data: { purpose: 'ROTATE_CREDENTIALS',
    targetIdentityProviderId: target.internalId, expirationSeconds: 3600, requireTwoSuccessfulTests: true } });
  const context = await browser.newContext();
  try {
    const rotation = await context.newPage();
    await openLink(rotation, link);
    const result = await sessionRequest(rotation, f, '/draft', { providerType: 'oidc', rotation: { clientSecret: '${vault.other_connection}' } });
    expect(result.status).toBe(400);
    expect(await f.providers()).toEqual([target]);
  } finally { await context.close(); }
});

test('consumed broker callbacks, including parallel replay, cannot count as second proof', async ({ page, f }) => {
  await openLink(page, await f.issue());
  await wizardDraft(page, f);
  let callback;
  const popup = await probe(page, 1, 'fixture-user', { capture: req => { callback = req.url(); } });
  const before = (await sessionRequest(page, f, '/probe-result')).body;
  expect(callback).toBeTruthy();
  // Native callbacks can redirect to an HTML error/completion shell with HTTP 200. Assert the security state.
  await Promise.all([popup.context().request.get(callback), popup.context().request.get(callback)]);
  expect((await sessionRequest(page, f, '/probe-result')).body).toEqual(before);
  expect(before.run).toBe(1);
  expect(await f.users()).toHaveLength(1);
  await popup.close();
  await (await probe(page, 2)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
});

test('admin revocation while recipient is open removes the draft and prevents mutations', async ({ browser, page, f }) => {
  await issuerPanel(page, f);
  const link = await f.issue();
  await page.getByRole('button', { name: 'Setup links', exact: true }).click();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  const recipient = await browser.newContext();
  try {
    const wizard = await recipient.newPage();
    await openLink(wizard, link);
    await wizardDraft(wizard, f);
    const row = page.getByRole('row').filter({ hasText: 'New connection' });
    await row.getByRole('button', { name: 'Kebab toggle', exact: true }).click();
    await page.getByRole('menuitem', { name: 'Revoke', exact: true }).click();
    await page.getByRole('dialog', { name: 'Revoke setup link?' }).getByRole('button', { name: 'Revoke', exact: true }).click();
    await expect.poll(() => f.providers()).toHaveLength(0);
    expect((await sessionRequest(wizard, f, '/test', {})).status).toBe(404);
    await wizard.reload();
    await expect(wizard.getByText('Setup unavailable', { exact: true })).toBeVisible();
  } finally { await recipient.close(); }
});

test('a dropped successful draft response recovers the existing draft after reload', async ({ page, f }) => {
  await openLink(page, await f.issue());
  let dropped = false;
  await page.route('**/session/draft', async route => {
    const response = await route.fetch();
    expect(response.status()).toBe(200);
    dropped = true;
    await route.abort('connectionreset');
  });
  // Drive the form without the helper's successful-response assertion.
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await page.getByTestId('metadata-mode-manual').click();
  for (const [id, key] of Object.entries({ 'authorization-url': 'authorizationUrl', 'token-url': 'tokenUrl',
    'userinfo-url': 'userInfoUrl', 'jwks-url': 'jwksUrl', issuer: 'issuer', 'client-id': 'clientId', 'client-secret': 'clientSecret' })) {
    await page.getByTestId(id).fill(f.oidc[key]);
  }
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await expect.poll(() => dropped).toBe(true);
  await page.unroute('**/session/draft');
  await page.reload();
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  expect(await f.providers()).toHaveLength(1);
});

test('popup denial displays a retry path without changing proof or provider count', async ({ page, f }) => {
  await openLink(page, await f.issue());
  await wizardDraft(page, f);
  await page.evaluate(() => { window.open = () => null; });
  await page.getByTestId('run-probe-1').click();
  await expect(page.getByRole('heading', { name: /Allow popups for this setup page/ })).toBeVisible();
  expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
  await page.reload();
  await (await probe(page, 1)).close();
  expect(await f.providers()).toHaveLength(1);
});
