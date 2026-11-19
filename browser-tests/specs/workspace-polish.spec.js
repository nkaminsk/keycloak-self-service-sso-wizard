import { test as productTest, expect } from '../support/fixtures.js';
import { startStack } from '../support/stack.js';
import { login, selectWorkspaceRealm } from '../support/ui.js';
import { configureNotification } from '../release-tests/notification.js';

const test = productTest.extend({
  stack: [async ({}, use, workerInfo) => {
    const stack = await startStack({ webhooks: true });
    console.log(`Candidate ${stack.image}; browser ${workerInfo.project.name}; ${stack.project}`);
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});

async function home(page, f) {
  await page.goto(`${f.base}/realms/master/idp-setup/admin`);
  await login(page, 'admin', 'browser-fixture-only');
  await expect(page.getByRole('button', { name: 'Previous links page', exact: true })).toBeVisible();
}

async function expectMenuInViewport(page, scope = page) {
  const menu = scope.locator('.sso-directory-results');
  await expect(menu).toBeVisible();
  const bounds = await menu.boundingBox();
  const viewport = page.viewportSize();
  expect(bounds.x).toBeGreaterThanOrEqual(0);
  expect(bounds.y).toBeGreaterThanOrEqual(0);
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(viewport.width + 1);
  expect(bounds.y + bounds.height).toBeLessThanOrEqual(viewport.height + 1);
}

test('initial realm chooser keeps its menu in mobile bounds and dismisses Escape without closing the dialog', async ({ page, f }) => {
  const path = `/admin/realms/${f.realm}`;
  const realm = await f.call(path);
  const displayName = 'Customer setup workspace';
  await f.call(path, { method: 'PUT', status: 204, data: { ...realm, displayName } });
  await page.setViewportSize({ width: 390, height: 700 });
  await home(page, f);
  const createLink = page.getByRole('button', { name: 'Create link', exact: true });
  await createLink.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  const chooser = dialog.getByRole('combobox', { name: 'Realm', exact: true });
  await dialog.getByRole('button', { name: 'Show realm choices', exact: true }).click();
  await chooser.fill(f.realm);
  const modalOption = dialog.getByRole('option').filter({ hasText: displayName });
  await expect(modalOption).toContainText(f.realm);
  await expect(modalOption).toContainText(realm.id);
  await expectMenuInViewport(page, dialog);
  await chooser.press('ArrowDown');
  await expect(modalOption).toBeFocused();
  await modalOption.press('Escape');
  await expect(chooser).toBeFocused();
  await expect(dialog.getByRole('listbox')).toHaveCount(0);
  await expect(dialog).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(createLink).toBeFocused();
  await createLink.press('Enter');
  await chooser.fill(f.realm);
  await dialog.getByRole('option').filter({ hasText: displayName }).focus();
  await page.keyboard.press('Enter');
  await expect(dialog.getByRole('button', { name: 'Create', exact: true })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(createLink).toBeFocused();
});

test('top realm menu retains selected context and keyboard focus within mobile viewport bounds', async ({ page, f }) => {
  const path = `/admin/realms/${f.realm}`;
  const realm = await f.call(path);
  const displayName = 'Customer setup workspace';
  await f.call(path, { method: 'PUT', status: 204, data: { ...realm, displayName } });
  await page.setViewportSize({ width: 390, height: 700 });
  await home(page, f);
  const picker = page.getByRole('combobox', { name: 'Realm', exact: true });
  await picker.fill(f.realm);
  const option = page.getByRole('option').filter({ hasText: displayName });
  await expect(option).toBeVisible();
  await expectMenuInViewport(page);
  await picker.press('ArrowDown');
  await expect(option).toBeFocused();
  await option.press('Enter');
  await expect(picker).toBeFocused();
  await expect(picker).toHaveValue(displayName);
  await expect(picker).toHaveAttribute('aria-expanded', 'false');
  await expect(picker).toHaveAccessibleDescription(new RegExp(`${f.realm}.*${realm.id}`));
  await picker.click();
  await expect(picker).toHaveValue(displayName);
  await expectMenuInViewport(page);
  await page.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(picker).toBeFocused();
  await expect(picker).toHaveAttribute('aria-expanded', 'false');
});

test('Connections stays flat in realms with and without organizations', async ({ page, f }) => {
  const plainRealm = `${f.realm}-plain`;
  await f.call('/admin/realms', { method: 'POST', status: 201,
    data: { realm: plainRealm, enabled: true, sslRequired: 'none', organizationsEnabled: false } });
  try {
    for (const [realm, alias] of [[f.realm, 'realm-owned'], [plainRealm, 'plain-realm-owned'], [f.realm, 'org-owned']]) {
      await f.call(`/admin/realms/${realm}/identity-provider/instances`, { method: 'POST', status: 201,
        data: { alias, providerId: 'oidc', enabled: true, config: f.oidc } });
    }
    await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, {
      method: 'POST', status: 204, data: 'org-owned',
    });
    await home(page, f);
    await page.getByRole('button', { name: 'Connections', exact: true }).click();
    await selectWorkspaceRealm(page, f.realm);
    const grid = page.getByRole('grid', { name: 'Existing SSO connections', exact: true });
    await expect(grid.locator('tbody tr')).toHaveCount(2);
    await page.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true }).check();
    await expect(grid.locator('tbody tr')).toHaveCount(1);
    await expect(grid).toContainText('realm-owned');
    await expect(grid).not.toContainText('org-owned');
    await selectWorkspaceRealm(page, plainRealm);
    await expect(grid.locator('tbody tr')).toHaveCount(1);
    await expect(grid).toContainText('plain-realm-owned');
    await expect(grid).toContainText('Realm Connection (no orgs)');
    await expect(page.getByRole('button', { name: 'Back to organizations', exact: true })).toHaveCount(0);
  } finally { await f.call(`/admin/realms/${plainRealm}`, { method: 'DELETE', status: 204 }); }
});

test('Activity condenses its split list and keeps the View action on one line', async ({ page, f }) => {
  await f.issue();
  await home(page, f);
  await selectWorkspaceRealm(page, f.realm);
  await page.getByRole('button', { name: 'Activity', exact: true }).click();
  const grid = page.getByRole('grid', { name: 'Setup activity', exact: true });
  await expect(grid.getByRole('columnheader')).toHaveCount(5);
  const view = grid.getByRole('button', { name: 'View event', exact: true });
  await expect(view).toHaveText('View');
  await view.click();
  await expect(grid.getByRole('columnheader')).toHaveCount(3);
  await expect(grid.locator('time')).toHaveCount(1);
  await expect(grid).toContainText(f.realm);
  await expect(grid).toContainText(f.org.name);
  expect(await grid.locator('..').evaluate(wrapper => wrapper.scrollWidth <= wrapper.clientWidth + 1)).toBe(true);
  const action = await view.boundingBox();
  expect(action.height).toBeLessThan(32);
  const aside = page.getByRole('complementary', { name: 'Activity details', exact: true });
  await aside.getByRole('button', { name: 'Close event details', exact: true }).click();
  await expect(grid.getByRole('columnheader')).toHaveCount(5);
});

test('Activity shows the original notification destination after the realm destination is replaced', async ({ page, f }) => {
  const original = await configureNotification(f, '/workspace-original');
  const link = await f.issue();
  const replacement = await configureNotification(f, '/workspace-replacement', original);
  expect(replacement.id).not.toBe(original.id);
  const realm = await f.call(`/admin/realms/${f.realm}`);
  const workspace = '/admin/realms/master/idp-setup-links/workspace';
  const history = await f.call(`${workspace}/activity?realmId=${realm.id}&setupLinkId=${link.id}&first=0&max=20`);
  const event = history.items.find(item => item.eventType === 'LINK_ISSUED');
  expect(event).toMatchObject({ setupLinkId: link.id, organization: { id: f.org.id } });
  const detail = await f.call(`${workspace}/activity/${event.id}`);
  expect(detail.deliveryCorrelationAvailable).toBe(true);
  expect(detail.deliveries).toHaveLength(1);
  expect(detail.deliveries[0]).toMatchObject({ webhookId: original.id, destinationUrl: original.url });
  await home(page, f);
  await selectWorkspaceRealm(page, f.realm);
  await page.getByRole('button', { name: 'Activity', exact: true }).click();
  const grid = page.getByRole('grid', { name: 'Setup activity', exact: true });
  await grid.getByRole('button', { name: 'View event', exact: true }).click();
  const aside = page.getByRole('complementary', { name: 'Activity details', exact: true });
  await expect(aside).toContainText(event.id);
  await aside.getByText('Notification delivery', { exact: true }).click();
  await expect(aside).toContainText(original.url);
  await expect(aside).toContainText(original.id);
  await expect(aside).not.toContainText(replacement.url);
  await expect(aside).not.toContainText(replacement.id);
});
