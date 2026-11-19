import { test, expect } from '../support/fixtures.js';
import { issuerPanel, openLink } from '../support/ui.js';

async function batches(items, action) {
  for (let first = 0; first < items.length; first += 8) {
    await Promise.all(items.slice(first, first + 8).map(action));
  }
}

test('admin discovery continues beyond 100 organizations and eligible rotation targets', async ({ page, f }) => {
  test.setTimeout(240_000);
  await batches(Array.from({ length: 101 }, (_, index) => index), async index => {
    await f.call(`/admin/realms/${f.realm}/organizations`, { method: 'POST', status: 201,
      data: { name: `ZZ Organization ${String(index).padStart(3, '0')}`, alias: `extra-${index}`, enabled: true } });
  });
  const providers = `/admin/realms/${f.realm}/identity-provider/instances`;
  await batches(Array.from({ length: 202 }, (_, index) => index), async index => {
    const draft = index < 101;
    const alias = `${draft ? 'a-draft' : 'z-target'}-${String(index).padStart(3, '0')}`;
    await f.call(providers, { method: 'POST', status: 201, data: { alias, providerId: 'oidc', enabled: true,
      config: { ...f.oidc, ...(draft ? { 'kc.setup.link.id': `excluded-${index}` }
        : { 'kc.setup.delegated-updates': 'true' }) } } });
    await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, {
      method: 'POST', status: 204, data: alias,
    });
  });
  const first = await f.call(`${f.links}/targets?organizationId=${f.org.id}&first=0&max=100`, { token: f.delegatedToken });
  const second = await f.call(`${f.links}/targets?organizationId=${f.org.id}&first=100&max=100`, { token: f.delegatedToken });
  expect(first).toHaveLength(100);
  expect(second).toHaveLength(1);
  expect(first.every(target => target.alias.startsWith('z-target'))).toBe(true);
  expect(new Set([...first, ...second].map(target => target.id)).size).toBe(101);
  const auth = { token: f.delegatedToken };
  const scopedTargets = `${f.links}/targets?organizationId=${f.org.id}`;
  expect(await f.call(`${scopedTargets}&after=${first.at(-1).id}&max=100`, auth)).toEqual(second);
  expect(await f.call(`${scopedTargets}&search=${second[0].alias}`, auth)).toEqual(second);
  expect(await f.call(`${f.links}/targets/${second[0].id}?organizationId=${f.org.id}`, auth)).toEqual(second[0]);
  expect(await f.call(`${f.links}/organizations?max=0`, auth)).toEqual([]);
  const visibleOrgs = await f.call(`${f.links}/organizations?max=20`, auth);
  expect(visibleOrgs.map(org => org.id)).toEqual([f.org.id]);
  expect(await f.call(`${f.links}/organizations?search=${f.other.id}`, auth)).toEqual([]);
  expect(await f.call(`${f.links}/organizations?after=${f.org.id}`, auth)).toEqual([]);
  await issuerPanel(page, f, true);
  await page.getByTestId('create-link').click();
  const selection = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  await selection.getByRole('textbox', { name: 'Search available organizations' }).fill('extra-100');
  await selection.getByRole('checkbox', { name: 'ZZ Organization 100', exact: true }).check();
  await selection.getByRole('textbox', { name: 'Search available organizations' }).fill('');
  await expect(selection.getByRole('group', { name: 'Available organizations', exact: true }).getByRole('checkbox')).toHaveCount(20);
  await expect(selection.getByRole('button', { name: 'Remove ZZ Organization 100', exact: true })).toBeVisible();
  await selection.getByRole('button', { name: 'Cancel', exact: true }).click();
  const organization = page.getByRole('combobox', { name: 'Organization', exact: true });
  await organization.fill('extra-100');
  await page.getByRole('option').filter({ hasText: 'ZZ Organization 100' }).click();
  await expect(organization).toHaveValue('ZZ Organization 100');
  await expect(page.getByText('No matching connections.', { exact: true })).toBeVisible();
  await organization.fill(f.org.id);
  await page.getByRole('option').filter({ has: page.getByText(f.org.name, { exact: true }) }).click();
  await expect(page.getByRole('button', { name: 'Create update link', exact: true })).toHaveCount(20);
  await page.getByRole('textbox', { name: 'Search connections' }).fill(second[0].alias);
  await expect(page.getByRole('button', { name: 'Create update link', exact: true })).toHaveCount(1);
  const targetRequests = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path === `${f.links}/targets` || path === `${f.links}/targets/${second[0].id}`) targetRequests.push(path);
  });
  await page.getByTestId(`update-connection-${second[0].id}`).click();
  const modal = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  const targetPicker = modal.getByRole('combobox', { name: 'Existing connection' });
  // A bound update resolves only the chosen native provider in its authorized realm.
  await expect(targetPicker.locator('option')).toHaveCount(2);
  await expect(targetPicker).toHaveAttribute('aria-busy', 'false');
  await expect(targetPicker).toBeEnabled();
  await expect(targetPicker).toHaveValue(second[0].id);
  expect(targetRequests).toEqual([`${f.links}/targets/${second[0].id}`]);
  const created = page.waitForResponse(response => response.url().endsWith(f.links) && response.request().method() === 'POST');
  await modal.getByRole('button', { name: 'Create', exact: true }).click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect((await response.json()).targetIdentityProviderAlias).toBe(second[0].alias);
});

test('admin status filtering includes matching links beyond the displayed page and counts only matches', async ({ page, f }) => {
  const oldest = await f.issue();
  await batches(Array.from({ length: 60 }), () => f.issue());
  await f.call(`${f.links}/${oldest.id}`, { method: 'DELETE', status: 204, token: f.delegatedToken });
  const filtered = await f.call(`${f.links}?first=0&max=50&status=REVOKED`, { token: f.delegatedToken });
  expect(filtered.total).toBe(1);
  expect(filtered.items.map(link => link.id)).toEqual([oldest.id]);
  await issuerPanel(page, f);
  await page.getByRole('button', { name: 'Setup links', exact: true }).click();
  await page.getByRole('button', { name: 'Go to next page' }).click();
  await page.getByRole('combobox', { name: 'Filter by status' }).selectOption('REVOKED');
  await expect(page.getByRole('grid').getByText('Revoked', { exact: true })).toBeVisible();
  await expect(page.getByRole('grid').locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('.sso-result-count[role=status]')).toContainText('1 setup link found');
  await expect(page.getByRole('button', { name: 'Go to next page' })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Go to previous page' })).toBeDisabled();
});

test('newer admin refreshes win and an open detail drawer reconciles with their rows', async ({ page, f }) => {
  const link = await f.issue();
  await issuerPanel(page, f);
  await page.getByRole('button', { name: 'Setup links', exact: true }).click();
  await page.getByRole('combobox', { name: 'Filter by status' }).selectOption('ALL');
  await page.getByRole('grid').locator('tbody tr').click();
  await expect(page.getByRole('heading', { name: 'Setup link details' })).toBeVisible();
  let releaseOld;
  let oldStarted;
  const held = new Promise(resolve => { releaseOld = resolve; });
  const started = new Promise(resolve => { oldStarted = resolve; });
  let count = 0;
  await page.route(`**${f.links}?*`, async route => {
    const response = await route.fetch();
    if (++count === 1) {
      oldStarted();
      await held;
    }
    await route.fulfill({ response });
  });
  try {
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await started;
    await f.call(`${f.links}/${link.id}`, { method: 'DELETE', status: 204, token: f.delegatedToken });
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(page.locator('.pf-v5-c-label__text').filter({ hasText: /^Revoked$/ })).toHaveCount(2);
    releaseOld();
    await expect(page.locator('.sso-result-count[role=status]')).toContainText('1 setup link found');
    await expect(page.getByRole('grid').getByText('Revoked', { exact: true })).toBeVisible();
    await page.getByRole('combobox', { name: 'Filter by status' }).selectOption('ACTIVE');
    await expect(page.getByRole('heading', { name: 'Setup link details' })).toHaveCount(0);
    await expect(page.locator('.sso-result-count[role=status]')).toContainText('0 setup links found');
  } finally {
    releaseOld();
    await page.unroute(`**${f.links}?*`);
  }
});

test('wizard validation focuses an announced summary and links invalid fields to their errors', async ({ page, f }) => {
  await openLink(page, await f.issue('oidc', { requireTwoSuccessfulTests: false }));
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await page.getByTestId('metadata-mode-manual').click();
  await page.getByTestId('next').click();
  const summary = page.getByRole('alert');
  await expect(summary).toBeFocused();
  const secret = page.getByTestId('client-secret');
  await expect(secret).toHaveAttribute('aria-invalid', 'true');
  await expect(secret).toHaveAttribute('aria-describedby', 'client-secret-error');
  await expect(page.locator('#client-secret-error')).toContainText('client secret');
  await summary.locator('a[href="#client-secret"]').click();
  await expect(secret).toBeFocused();
});

test('owner profile dialogs save name and recipient branding across repeated edits and reopening', async ({ page, f }) => {
  const settingsBefore = await f.call(`${f.links}/profiles/settings`);
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  const workspace = page.getByRole('region', { name: 'Setup profiles', exact: true });
  await workspace.getByRole('button', { name: 'New profile', exact: true }).click();
  let dialog = page.getByRole('dialog', { name: 'New profile', exact: true });
  await expect(dialog).toBeVisible();
  await dialog.getByRole('textbox', { name: 'Profile name', exact: true }).fill('Browser profile initial');
  await dialog.getByRole('textbox', { name: 'Brand name', exact: true }).fill('Initial recipient display');
  const created = page.waitForResponse(response => response.request().method() === 'POST'
    && response.url().endsWith(`${f.links}/profiles`));
  await dialog.getByRole('button', { name: 'Save profile', exact: true }).click();
  const creation = await created;
  expect(creation.status()).toBe(201);
  let current = await creation.json();
  expect(current).toMatchObject({ name: 'Browser profile initial', revision: 1,
    policy: { branding: { name: 'Initial recipient display' } } });
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(workspace.getByRole('button', { name: 'Edit Browser profile initial', exact: true })).toBeVisible();
  const profilePath = `${f.links}/profiles/${current.id}`;

  for (const revision of [2, 3]) {
    const expectedName = `Browser profile revision ${revision}`;
    const expectedBranding = `Recipient display revision ${revision}`;
    await workspace.getByRole('button', { name: `Edit ${current.name}`, exact: true }).click();
    dialog = page.getByRole('dialog', { name: `Edit ${current.name}`, exact: true });
    await expect(dialog.getByRole('button', { name: 'Save profile', exact: true })).toBeEnabled();
    await dialog.getByRole('textbox', { name: 'Profile name', exact: true }).fill(expectedName);
    await dialog.getByRole('textbox', { name: 'Brand name', exact: true }).fill(expectedBranding);
    const published = page.waitForResponse(response => response.request().method() === 'PUT'
      && response.url().endsWith(profilePath));
    await dialog.getByRole('button', { name: 'Save profile', exact: true }).click();
    const publication = await published;
    expect(publication.request().postDataJSON()).toMatchObject({ name: expectedName,
      expectedVersion: current.version, policy: { branding: { name: expectedBranding } } });
    expect(publication.status()).toBe(200);
    const saved = await publication.json();
    expect(saved).toMatchObject({ id: current.id, name: expectedName, revision,
      policy: { branding: { name: expectedBranding } } });
    expect(saved.version).toBeGreaterThan(current.version);
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(workspace.getByText(`Profile "${expectedName}" saved.`, { exact: true })).toBeVisible();
    await workspace.getByRole('button', { name: `Edit ${expectedName}`, exact: true }).click();
    dialog = page.getByRole('dialog', { name: `Edit ${expectedName}`, exact: true });
    await expect(dialog.getByRole('textbox', { name: 'Profile name', exact: true })).toHaveValue(expectedName);
    await expect(dialog.getByRole('textbox', { name: 'Brand name', exact: true })).toHaveValue(expectedBranding);
    const persisted = await f.call(profilePath);
    expect(persisted).toMatchObject({ id: current.id, name: expectedName, revision, version: saved.version,
      policy: { branding: { name: expectedBranding } } });
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    current = persisted;
  }

  expect(await f.call(`${f.links}/profiles/settings`)).toEqual(settingsBefore);
});

test('main setup link form switches from new to existing connection and requires an explicit target', async ({ page, f }) => {
  const alias = 'main-form-existing-target';
  const providerPath = `/admin/realms/${f.realm}/identity-provider/instances`;
  await f.call(providerPath, { method: 'POST', status: 201,
    data: { alias, providerId: 'oidc', enabled: true, displayName: 'Existing main form fixture',
      config: { ...f.oidc, clientAuthMethod: 'client_secret_post', validateSignature: 'true', useJwksUrl: 'true' } } });
  await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, {
    method: 'POST', status: 204, data: alias,
  });
  const nativeBefore = await f.providers();
  const target = nativeBefore.find(provider => provider.alias === alias);
  expect(target?.internalId).toBeTruthy();
  await issuerPanel(page, f, true);
  await page.getByTestId('create-link').click();
  const modal = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  const newConnection = modal.getByRole('radio', { name: 'Set up a new connection', exact: true });
  const existingConnection = modal.getByRole('radio', { name: 'Update an existing connection', exact: true });
  await expect(newConnection).toBeChecked();
  await modal.getByRole('checkbox', { name: f.org.name, exact: true }).check();
  await expect(modal.getByRole('combobox', { name: 'Existing connection', exact: true })).toHaveCount(0);
  await existingConnection.check();
  const picker = modal.getByRole('combobox', { name: 'Existing connection', exact: true });
  await expect(picker).toBeVisible();
  await expect(picker).toHaveValue('');
  const mutations = [];
  page.on('request', request => {
    if (request.method() === 'POST' && request.url().endsWith(f.links)) mutations.push(request);
  });
  await modal.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(picker).toHaveAttribute('aria-invalid', 'true');
  expect(mutations).toHaveLength(0);
  await picker.selectOption(target.internalId);
  await newConnection.check();
  await expect(picker).toHaveCount(0);
  await existingConnection.check();
  await expect(picker).toBeVisible();
  await expect(picker).toHaveValue('');
  await picker.selectOption(target.internalId);
  await modal.getByLabel('Require two successful sign-in tests', { exact: true }).check();
  const created = page.waitForResponse(response => response.request().method() === 'POST'
    && response.url().endsWith(f.links));
  await modal.getByRole('button', { name: 'Create', exact: true }).click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON()).toMatchObject({ purpose: 'ROTATE_CREDENTIALS',
    targetIdentityProviderId: target.internalId, requireTwoSuccessfulTests: true });
  expect(response.request().postDataJSON()).not.toHaveProperty('organizationId');
  const link = await response.json();
  expect(link).toMatchObject({ purpose: 'ROTATE_CREDENTIALS', organizationId: f.org.id,
    targetIdentityProviderAlias: alias, connectionId: target.internalId, status: 'ACTIVE' });
  expect(mutations).toHaveLength(1);
  await expect(page.getByRole('dialog', { name: 'Setup link created', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  const history = await f.call(`${f.links}?organizationId=${f.org.id}&connectionId=${target.internalId}`);
  expect(history.items.map(item => item.id)).toEqual([link.id]);
  const nativeAfter = await f.providers();
  expect(nativeAfter).toHaveLength(nativeBefore.length);
  expect(nativeAfter.find(provider => provider.internalId === target.internalId)).toMatchObject({
    internalId: target.internalId, alias, enabled: target.enabled, providerId: target.providerId, config: target.config,
  });
});
