import { randomBytes, createHash } from 'node:crypto';
import { test as base, expect } from '../support/fixtures.js';
import { startStack } from '../support/stack.js';
import { openLink, wizardDraft, probe, activate, applicationLogin, issuerPanel, login } from '../support/ui.js';

// Provisioning is compiled into this optimized image and turned on at run time only for this journey.
const test = base.extend({
  stack: [async ({}, use, workerInfo) => {
    const stack = await startStack({ prebuiltImage: null, composeFiles: ['compose.provisioning.yml'] });
    console.log(`Candidate ${stack.image}; browser ${workerInfo.project.name}; provisioning on; ${stack.project}`);
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});

async function scim(baseUrl, token, method, path, body) {
  const response = await fetch(baseUrl + path, { method, signal: AbortSignal.timeout(15_000), headers: {
    Authorization: `Bearer ${token}`, Accept: 'application/scim+json',
    ...(body ? { 'Content-Type': 'application/scim+json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: response.status, body: await response.json().catch(() => null) };
}

async function disabledSignIn(browser, f, alias) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const params = new URLSearchParams({ client_id: 'fixture-app', response_type: 'code', scope: 'openid',
      redirect_uri: `${f.base}/app-callback`, kc_idp_hint: alias, state: randomBytes(8).toString('hex'),
      code_challenge: createHash('sha256').update(randomBytes(32)).digest('base64url'), code_challenge_method: 'S256' });
    await page.goto(`${f.base}/realms/${f.realm}/protocol/openid-connect/auth?${params}`);
    await login(page, 'fixture-user');
    await expect(page.getByText(/account is disabled/i)).toBeVisible();
  } finally { await context.close(); }
}

test('the recipient turns provisioning on once and the first sign-in lands on the provisioned account', async ({ browser, page, f }) => {
  const request = { organizationId: f.org.id, allowedProviderTypes: ['oidc'], expirationSeconds: 3600,
    requireTwoSuccessfulTests: false, provisioning: { scopes: ["get:users", "post:users", "put:users", "patch:users", "delete:users", "get:groups", "post:groups"], tokenLifetimeDays: 30 } };
  // Organization-delegated issuers cannot offer provisioning; owners with user management can.
  await f.call(f.links, { method: 'POST', status: 403, token: f.delegatedToken, data: request });
  const malformed = await f.call(f.links, { method: 'POST', status: 400, data: {
    ...request, provisioning: { ...request.provisioning, scopes: ['get:users', null] },
  } });
  expect(malformed.error).toBe('invalid_provisioning_scopes');
  const link = await f.call(f.links, { method: 'POST', status: 201, data: request });
  expect(link.provisioningOffered).toBe(true);

  await openLink(page, link);
  await wizardDraft(page, f, 'oidc');
  const [{ alias, displayName }] = await f.providers();
  await (await probe(page, 1)).close();
  await activate(page);

  const panel = page.getByRole('region', { name: 'Provisioning (optional)' });
  await expect(panel.getByText('Provisioning keeps users and groups in sync from your directory. You can skip this.')).toBeVisible();
  await panel.getByRole('button', { name: 'Turn on provisioning', exact: true }).click();
  await expect(panel.getByText("Copy this token now. You won't see it again.")).toBeVisible();
  const value = label => panel.locator('.sso-provisioning-value').filter({ hasText: label }).locator('code');
  const scimBaseUrl = (await value('SCIM base URL').textContent()).trim();
  const token = (await value('Token').textContent()).trim();
  expect(scimBaseUrl).toMatch(new RegExp(`/realms/${f.realm}/scim-provisioning/connections/[0-9a-f-]{36}/scim/v2$`));
  expect(token).toMatch(/^p1\./);
  await expect(panel.getByText('Groups you push are created for this connection and can include only users it provisioned.')).toBeVisible();

  // A reload never shows the token again.
  await page.reload();
  await expect(page.getByRole('region', { name: 'Provisioning (optional)' })
    .getByText('Provisioning was set up for this connection.')).toBeVisible();
  await expect(page.getByText(token)).toHaveCount(0);

  // The directory provisions the person; externalId is the OIDC subject this connection receives at sign-in.
  const created = await scim(scimBaseUrl, token, 'POST', '/Users', {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: 'provisioned.person', externalId: f.fixtureUser.id,
    active: true, name: { givenName: 'Provisioned', familyName: 'Person' }, emails: [{ value: 'person@acme.example', primary: true }] });
  expect(created.status, JSON.stringify(created.body)).toBe(201);
  const account = (await f.call(`/admin/realms/${f.realm}/users?exact=true&username=provisioned.person`))[0];
  const members = await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/members`);
  expect(members.map(member => member.id)).toContain(account.id);

  // The first SSO sign-in uses the provisioned account: no account-linking prompt and no second account.
  expect(await applicationLogin(browser, f, alias)).toBe(account.id);
  const linked = (await f.federation()).filter(entry => entry.links.some(item => item.identityProvider === alias));
  expect(linked.map(entry => entry.user.id)).toEqual([account.id]);

  // A leaver in the directory can no longer sign in through the connection.
  const left = await scim(scimBaseUrl, token, 'PATCH', `/Users/${created.body.id}`, {
    schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations: [{ op: 'replace', path: 'active', value: false }] });
  expect(left.status, JSON.stringify(left.body)).toBe(200);
  await disabledSignIn(browser, f, alias);

  await page.setViewportSize({ width: 390, height: 844 });
  await issuerPanel(page, f, true);
  const disable = page.getByRole('button', { name: 'Disable provisioning', exact: true });
  await disable.click();
  const confirmation = page.getByRole('dialog', { name: 'Disable provisioning?', exact: true });
  const directoryId = new URL(scimBaseUrl).pathname.split('/').at(-3);
  await expect(confirmation).toContainText(displayName || alias);
  await expect(confirmation).toContainText(f.org.name);
  await expect(confirmation).toContainText(directoryId);
  await expect(confirmation.getByRole('button', { name: 'Cancel', exact: true })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(disable).toBeFocused();
  expect((await scim(scimBaseUrl, token, 'GET', '/ServiceProviderConfig')).status).toBe(200);
  await disable.click();
  const disableResponse = page.waitForResponse(response => response.request().method() === 'POST'
    && new URL(response.url()).pathname.endsWith('/provisioning/disable'));
  await confirmation.getByRole('button', { name: 'Disable permanently', exact: true }).click();
  expect(new URL((await disableResponse).url()).searchParams.get('provisioningConnectionId')).toBe(directoryId);
  await expect(page.getByRole('heading', { name: /Provisioning disabled\./ })).toBeVisible();
  expect((await scim(scimBaseUrl, token, 'GET', '/ServiceProviderConfig')).status).toBe(401);
});

test('a recipient can still view completed SSO after the issuer withdraws its provisioning offer', async ({ page, f }) => {
  const link = await f.call(f.links, { method: 'POST', status: 201, data: {
    organizationId: f.org.id, allowedProviderTypes: ['oidc'], expirationSeconds: 3600,
    provisioning: { scopes: ['get:users'], tokenLifetimeDays: 30 },
  } });
  await openLink(page, link);
  await wizardDraft(page, f, 'oidc');
  await (await probe(page, 1)).close();
  await activate(page);

  const panel = page.getByRole('region', { name: 'Provisioning (optional)' });
  await expect(panel.getByRole('button', { name: 'Turn on provisioning', exact: true })).toBeVisible();
  await f.call(`${f.links}/${link.id}`, { method: 'DELETE', status: 204 });
  await page.reload();
  await expect(page.getByText(/provisioning offer withdrawn/i)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Turn on provisioning', exact: true })).toHaveCount(0);
});
