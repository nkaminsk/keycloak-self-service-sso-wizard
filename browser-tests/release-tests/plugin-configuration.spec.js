import { test as productTest, expect } from '../support/fixtures.js';
import { releaseStack } from './stack.js';
import { issuerPanel, selectWorkspaceRealm } from '../support/ui.js';
import { configureNotification, notificationPath } from './notification.js';

const test = productTest.extend({
  stack: [async ({}, use) => {
    const stack = await releaseStack({ cluster: true, outbox: true });
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});

test('owner configuration is live on both nodes and reveals only configured secret indicators', { tag: '@server' }, async ({ f }) => {
  expect(await f.call(`${f.links}/access`)).toEqual({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: true, provisioningAvailable: false });
  expect(await f.call(`${f.links}/access`, { token: f.delegatedToken })).toEqual({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true, provisioningAvailable: false });
  await f.call(`${f.links}/configuration`, { token: f.delegatedToken, status: 403 });
  const config = await f.call(`${f.links}/configuration`);
  expect(config).toMatchObject({ schemaVersion: 1, keycloakVersion: '26.8.2', realmName: f.realm,
    setupBaseUrl: f.wizard, deployment: { sharedRateKeyConfigured: true,
      webhookEncryptionKeyConfigured: true, outbox: { enabledTargetLimit: 1 } } });
  expect(config.pluginVersion).toMatch(/^\d+\.\d+\.\d+/);
  expect(config.profileSettings).toMatchObject({ defaultProfileId: null, defaultProfileRevision: null });
  const encoded = JSON.stringify(config);
  for (const forbidden of ['jdbc:', 'release-fixture-only', 'release-fixture-shared-hmac-key',
    'ZGVtby1vbmx5LXdlaG9vay1rZXktMzItYnl0ZXMhISE=']) expect(encoded).not.toContain(forbidden);
  const profile = await f.mappingProfile();
  await f.call(`${f.links}/configuration`, { headers: { 'x-release-fixture-node': '2' } });
  await f.call(`${f.links}/profiles/settings`, { method: 'PUT', status: 204, data: {
    completionOrigins: ['https://app.example'], defaultProfileId: profile.id, defaultProfileRevision: profile.revision,
  }, headers: { 'x-release-fixture-node': '1' } });
  await expect.poll(async () => (await f.call(`${f.links}/configuration`, {
    headers: { 'x-release-fixture-node': '2' },
  })).profileSettings).toEqual(expect.objectContaining({ completionOrigins: ['https://app.example'],
    defaultProfileId: profile.id, defaultProfileRevision: profile.revision }));
  const created = await configureNotification(f);
  expect(created.secret).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
  const readback = await f.call(`${f.links}/configuration`, { headers: { 'x-release-fixture-node': '2' } });
  expect(readback.notification).toMatchObject({ configured: true, id: created.id, url: created.url });
  expect(JSON.stringify(readback)).not.toContain(created.secret);
  expect(readback.notification).not.toHaveProperty('secret');
  const unchanged = await configureNotification(f, '/fast', created);
  expect(unchanged.id).toBe(created.id); expect(unchanged.secret).toBeNull();
  await f.call(notificationPath(f), { method: 'PUT', token: f.delegatedToken, status: 403,
    data: { expectedId: created.id, expectedRevision: created.revision, url: null } });
  await f.call(`${f.links}/organizations/${f.org.id}/integrations/webhooks`, {
    method: 'POST', status: 405, data: { url: created.url },
  });
});

test('owner realm settings validates, saves and handles stale notification edits on desktop and mobile', async ({ browser, page, f }) => {
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await selectWorkspaceRealm(page, f.realm);
  const settings = page.getByRole('region', { name: 'Realm settings', exact: true });
  await settings.locator('summary').filter({ hasText: 'Optional realm settings' }).click();
  const input = settings.getByRole('textbox', { name: 'Backend notification URL', exact: true });
  await input.fill('https://unapproved.example/callback');
  await settings.getByRole('button', { name: 'Configure notification', exact: true }).click();
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await input.fill('http://127.0.0.1:8099/fast');
  await settings.getByRole('button', { name: 'Configure notification', exact: true }).click();
  const reveal = page.getByRole('dialog', { name: 'Save this signing secret now', exact: true });
  await expect(reveal).toBeVisible();
  await reveal.getByRole('button', { name: 'I have saved the signing secret', exact: true }).click();
  await page.reload();
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await selectWorkspaceRealm(page, f.realm);
  await settings.locator('summary').filter({ hasText: 'Optional realm settings' }).click();
  await expect(input).toHaveValue('http://127.0.0.1:8099/fast');
  await expect(reveal).not.toBeVisible();
  await configureNotification(f, '/slow'); // A second owner changes the realm while this tab is open.
  await input.fill('http://127.0.0.1:8099/failure');
  await settings.getByRole('button', { name: 'Replace notification', exact: true }).click();
  await expect(settings.getByRole('alert')).toContainText('notification changed');
  await expect(input).toHaveValue('http://127.0.0.1:8099/failure');
  await settings.getByRole('button', { name: 'Reload settings', exact: true }).click();
  await expect(input).toHaveValue('http://127.0.0.1:8099/slow');
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  const delegatedContext = await browser.newContext();
  try {
    const delegated = await delegatedContext.newPage();
    await issuerPanel(delegated, f);
    await expect(delegated.getByRole('button', { name: 'Settings', exact: true })).toHaveCount(0);
  } finally { await delegatedContext.close(); }
});
