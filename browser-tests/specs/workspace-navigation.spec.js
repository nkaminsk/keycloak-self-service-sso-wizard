import { test, expect, password } from '../support/fixtures.js';
import { adminPassword } from '../support/stack.js';
import { issuerPanel, login, selectWorkspaceRealm } from '../support/ui.js';

const gridFor = page => page.getByRole('grid', { name: 'Existing SSO connections', exact: true });
const catalogueResponse = (page, predicate = () => true) => page.waitForResponse(response => {
  const url = new URL(response.url());
  return response.request().method() === 'GET' && url.pathname.endsWith('/workspace/connections') && predicate(url.searchParams);
});

async function home(page, f) {
  await page.goto(`${f.base}/realms/master/idp-setup/admin`);
  await login(page, 'admin', adminPassword);
  await expect(page.getByRole('button', { name: 'Previous links page', exact: true })).toBeVisible();
}

async function nativeConnection(f, realm, alias, { organizationIds = [], displayName = alias, providerId = 'oidc', config = f.oidc } = {}) {
  const path = `/admin/realms/${realm}/identity-provider/instances`;
  await f.call(path, { method: 'POST', status: 201, data: { alias, displayName, providerId, enabled: true, config } });
  for (const id of organizationIds) await f.call(`/admin/realms/${realm}/organizations/${id}/identity-providers`, {
    method: 'POST', status: 204, data: alias,
  });
  return f.call(`${path}/${encodeURIComponent(alias)}`);
}

async function selectOrganization(page, organization) {
  await page.getByRole('combobox', { name: 'Organization', exact: true }).fill(organization.id);
  await page.getByRole('option').filter({ has: page.getByText(organization.name, { exact: true }) }).click();
}

async function ownerToken(f) {
  const user = await f.user(f.realm, 'catalogue-owner', 'catalogue-owner@acme.example');
  const client = (await f.call(`/admin/realms/${f.realm}/clients?clientId=realm-management`))[0];
  const role = await f.call(`/admin/realms/${f.realm}/clients/${client.id}/roles/realm-admin`);
  await f.call(`/admin/realms/${f.realm}/users/${user.id}/role-mappings/clients/${client.id}`, {
    method: 'POST', status: 204, data: [role],
  });
  return f.loginToken(f.realm, 'catalogue-owner', password);
}

test('explicit configuration scope preserves the selected realm and clearing it stays in realm mode', async ({ page, f }) => {
  await home(page, f);
  await selectWorkspaceRealm(page, f.realm);
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  await expect(page.getByRole('radio', { name: 'Realm profiles', exact: true })).toBeChecked();
  await expect(page.getByRole('combobox', { name: 'Realm', exact: true })).toHaveValue(f.realm);
  await page.getByRole('radio', { name: 'Instance profiles', exact: true }).check();
  await expect(page.getByRole('combobox', { name: 'Realm', exact: true })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Instance profiles', exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByRole('radio', { name: 'Instance settings', exact: true })).toBeChecked();
  await expect(page.getByRole('heading', { name: 'Instance settings', exact: true })).toBeVisible();
  await page.getByRole('radio', { name: 'Realm settings', exact: true }).check();
  const picker = page.getByRole('combobox', { name: 'Realm', exact: true });
  await expect(picker).toHaveValue(f.realm);
  await page.getByRole('button', { name: 'Clear realm', exact: true }).click();
  await expect(picker).toHaveValue('');
  await expect(page.getByRole('radio', { name: 'Realm settings', exact: true })).toBeChecked();
  await expect(page.getByText('Choose a realm to manage its shared settings.', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  await expect(page.getByRole('radio', { name: 'Realm profiles', exact: true })).toBeChecked();
  await expect(page.getByText('Choose a realm to manage its reusable setup profiles.', { exact: true })).toBeVisible();
  await selectWorkspaceRealm(page, f.idpRealm);
  await page.getByRole('radio', { name: 'Instance profiles', exact: true }).check();
  await page.getByRole('radio', { name: 'Realm profiles', exact: true }).check();
  await expect(picker).toHaveValue(f.idpRealm);
});

test('global Connections pages and filters a safe catalogue without per-realm catalogue requests', async ({ page, f }) => {
  test.setTimeout(240_000);
  const realm = await f.call(`/admin/realms/${f.realm}`);
  await f.call(`/admin/realms/${f.realm}`, { method: 'PUT', status: 204,
    data: { ...realm, displayName: 'Customer realm display name' } });
  const shared = await nativeConnection(f, f.realm, 'duplicate-alias', {
    displayName: 'Customer shared connection', organizationIds: [f.org.id, f.other.id],
  });
  const duplicate = await nativeConnection(f, f.idpRealm, 'duplicate-alias', { displayName: 'Other realm connection' });
  for (let index = 0; index < 21; index++) await nativeConnection(f, f.realm, `zz-extra-${String(index).padStart(2, '0')}`, {
    displayName: index === 0 ? 'Literal %_! connection' : `Additional connection ${index}`,
  });
  await nativeConnection(f, f.realm, 'hidden-draft', { config: { ...f.oidc, 'kc.setup.link.id': 'draft-only' } });
  await nativeConnection(f, f.realm, 'hidden-social', { providerId: 'google', config: { clientId: 'unused', clientSecret: 'unused-social-secret' } });
  const requests = [];
  page.on('request', request => requests.push(request.url()));
  await home(page, f);
  const firstPage = catalogueResponse(page);
  await page.getByRole('button', { name: 'Connections', exact: true }).click();
  const first = await firstPage;
  expect(first.status()).toBe(200);
  const initial = await first.json();
  expect(initial).toMatchObject({ first: 0, max: 20, total: 23 });
  expect(initial.items).toHaveLength(20);
  expect(JSON.stringify(initial)).not.toMatch(/clientSecret|fixture-client-secret|kc\.setup\.link\.id|hidden-draft|hidden-social/);
  const grid = gridFor(page);
  await expect(grid.locator('tbody tr')).toHaveCount(20);
  expect(requests.filter(value => new URL(value).pathname.endsWith('/workspace/connections'))).toHaveLength(1);
  expect(requests.some(value => /\/identity-provider\/instances|\/idp-setup-links\/connections(?:\?|$)/.test(value))).toBe(false);
  const nextPage = catalogueResponse(page, query => query.get('first') === '20');
  await page.getByRole('button', { name: 'Next connections page', exact: true }).click();
  expect((await (await nextPage).json()).items).toHaveLength(3);
  await expect(grid.locator('tbody tr')).toHaveCount(3);

  const realmPage = catalogueResponse(page, query => query.get('realmId') === realm.id && query.get('first') === '0');
  await selectWorkspaceRealm(page, f.realm);
  expect((await (await realmPage).json()).total).toBe(22);
  const resetPage = catalogueResponse(page, query => !query.has('realmId') && !query.has('organizationId'));
  await page.getByRole('button', { name: 'Clear realm', exact: true }).click();
  expect(await (await resetPage).json()).toMatchObject({ first: 0, max: 20, total: 23 });
  await expect(grid.locator('tbody tr')).toHaveCount(20);
  const selectedAgain = catalogueResponse(page, query => query.get('realmId') === realm.id && query.get('first') === '0');
  await selectWorkspaceRealm(page, f.realm);
  expect((await (await selectedAgain).json()).total).toBe(22);
  const orgPage = catalogueResponse(page, query => query.get('organizationId') === f.other.id);
  await selectOrganization(page, f.other);
  const orgData = await (await orgPage).json();
  expect(orgData.total).toBe(1);
  expect(orgData.items[0].connection.id).toBe(shared.internalId);
  await expect(grid.locator('tbody tr')).toHaveCount(1);
  const row = grid.getByRole('row').filter({ has: page.getByTestId(`update-connection-${shared.internalId}`) });
  await expect(row).toContainText('Display name');
  await expect(row).toContainText('Alias: duplicate-alias');
  await expect(row).toContainText('Display name: Customer realm display name');
  await expect(row).toContainText(`Realm name: ${f.realm}`);
  await expect(row).toContainText(realm.id);
  await row.locator('summary').click();
  for (const id of [f.org.id, f.other.id]) await expect(row).toContainText(id);
  const realmOnlyPage = catalogueResponse(page, query => query.get('realmOnly') === 'true' && !query.has('organizationId'));
  await page.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true }).check();
  expect((await (await realmOnlyPage).json()).total).toBe(21);

  await page.getByRole('button', { name: 'Clear filters', exact: true }).click();
  const duplicates = catalogueResponse(page, query => query.get('search') === 'duplicate-alias');
  await page.getByRole('textbox', { name: 'Search connections', exact: true }).fill('duplicate-alias');
  const matching = await (await duplicates).json();
  expect(matching.total).toBe(2);
  expect(new Set(matching.items.map(item => item.connection.id))).toEqual(new Set([shared.internalId, duplicate.internalId]));
  await expect(grid.locator('tbody tr')).toHaveCount(2);
  const literal = catalogueResponse(page, query => query.get('search') === '%_!');
  await page.getByRole('textbox', { name: 'Search connections', exact: true }).fill('%_!');
  expect((await (await literal).json()).total).toBe(1);
  await expect(grid).toContainText('Literal %_! connection');
});

test('flat connection rows add organizations and create update links for exact IDs in the correct realm', async ({ page, f }) => {
  const first = await nativeConnection(f, f.realm, 'same-alias', { displayName: 'First customer connection', organizationIds: [f.org.id] });
  const second = await nativeConnection(f, f.idpRealm, 'same-alias', { displayName: 'Second customer connection' });
  await home(page, f);
  await page.getByRole('button', { name: 'Connections', exact: true }).click();
  const grid = gridFor(page);
  await expect(grid.locator('tbody tr')).toHaveCount(2);
  const firstRow = grid.getByRole('row').filter({ has: page.getByTestId(`update-connection-${first.internalId}`) });
  await firstRow.getByRole('button', { name: 'Add organizations', exact: true }).click();
  const adding = page.getByRole('dialog', { name: 'Add organizations to First customer connection', exact: true });
  await expect(adding.getByRole('checkbox', { name: f.org.name, exact: true })).toBeChecked();
  await expect(adding.getByRole('checkbox', { name: f.org.name, exact: true })).toBeDisabled();
  await adding.getByRole('checkbox', { name: f.other.name, exact: true }).check();
  const associated = page.waitForResponse(response => response.request().method() === 'POST'
    && response.url().endsWith(`${f.links}/connections/${first.internalId}/organizations`));
  await adding.getByRole('button', { name: 'Add selected organizations', exact: true }).click();
  const associationResponse = await associated;
  expect(associationResponse.status()).toBe(200);
  const association = await associationResponse.json();
  expect(association.id).toBe(first.internalId);
  expect([...association.organizationIds].sort()).toEqual([f.org.id, f.other.id].sort());
  await expect(adding).toHaveCount(0);
  await expect(firstRow.locator('summary')).toContainText('2 organizations');

  for (const [realm, target, organizationIds] of [[f.realm, first, [f.org.id, f.other.id]], [f.idpRealm, second, []]]) {
    await page.getByTestId(`update-connection-${target.internalId}`).click();
    const dialog = page.getByRole('dialog', { name: 'Create setup link', exact: true });
    await expect(dialog.getByRole('radio', { name: 'Update an existing connection', exact: true })).toBeChecked();
    await expect(dialog.getByRole('combobox', { name: 'Existing connection', exact: true })).toHaveValue(target.internalId);
    await dialog.getByRole('checkbox', { name: 'Require two successful sign-in tests', exact: true }).check();
    const issued = page.waitForResponse(response => response.request().method() === 'POST'
      && response.url().endsWith(`/admin/realms/${realm}/idp-setup-links`));
    await dialog.getByRole('button', { name: 'Create', exact: true }).click();
    const response = await issued;
    expect(response.status()).toBe(201);
    expect(response.request().postDataJSON()).toMatchObject({ purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId });
    const link = await response.json();
    expect(link).toMatchObject({ targetIdentityProviderAlias: target.alias, purpose: 'ROTATE_CREDENTIALS' });
    expect([...link.organizationIds].sort()).toEqual([...organizationIds].sort());
    expect(link.setupUrl).toContain(`/realms/${realm}/idp-setup`);
    await expect(page.getByRole('dialog', { name: 'Setup link created', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Done', exact: true }).click();
  }
});

test('native realm owners only see their connection catalogue and org delegates retain their scoped browser', async ({ page, browser, f }) => {
  const owned = await nativeConnection(f, f.realm, 'owned-connection', { organizationIds: [f.org.id] });
  const foreign = await nativeConnection(f, f.idpRealm, 'private-other-realm');
  const foreignRealm = await f.call(`/admin/realms/${f.idpRealm}`);
  const token = await ownerToken(f);
  const path = `/admin/realms/${f.realm}/idp-setup-links/workspace`;
  const own = await f.call(`${path}/connections`, { token });
  expect(own.total).toBe(1);
  expect(own.items.map(item => item.connection.id)).toEqual([owned.internalId]);
  expect(JSON.stringify(own)).not.toContain(foreign.internalId);
  expect(await f.call(`${path}/connections?realmId=${foreignRealm.id}`, { token })).toMatchObject({ total: 0, items: [] });
  await f.call(`${path}/connections`, { token: f.delegatedToken, status: 403 });

  await page.goto(f.admin);
  await login(page, 'catalogue-owner');
  await page.getByRole('button', { name: 'Connections', exact: true }).click();
  await expect(gridFor(page).locator('tbody tr')).toHaveCount(1);
  await expect(gridFor(page)).toContainText(owned.alias);
  await expect(gridFor(page)).not.toContainText(foreign.alias);
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  await expect(page.getByRole('radio', { name: 'Instance profiles', exact: true })).toBeDisabled();
  await expect(page.getByRole('radio', { name: 'Realm profiles', exact: true })).toBeChecked();

  const delegated = await browser.newContext();
  try {
    const scoped = await delegated.newPage();
    await issuerPanel(scoped, f);
    await expect(scoped.getByRole('region', { name: 'Organizations and connections', exact: true })).toBeVisible();
    await expect(gridFor(scoped)).toHaveCount(0);
  } finally { await delegated.close(); }
});
