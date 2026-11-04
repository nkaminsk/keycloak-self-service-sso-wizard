import { test as base, expect, Fixture } from '../support/fixtures.js';
import { login, issuerPanel, openLink, wizardDraft, probe, activate } from '../support/ui.js';

const test = base.extend({
  scopeMode: ['organization', { option: true }],
  f: async ({ stack, scopeMode }, use) => {
    const fixture = new Fixture(stack);
    try {
      await fixture.init({ organizations: scopeMode === 'organization' });
      await use(fixture);
    } finally {
      if (fixture.token) await fixture.dispose();
    }
  },
});

test('master opens unexpired links across realms, including an in-progress invitation, before choosing a realm', async ({ page, f }) => {
  const first = await f.issue();
  await openLink(page, first);
  await wizardDraft(page, f);
  await f.call(`${f.links}/integrations/events`, { token: f.delegatedToken, status: 403 });
  const otherRealm = `${f.realm}-another`;
  await f.call('/admin/realms', { method: 'POST', status: 201,
    data: { realm: otherRealm, enabled: true, sslRequired: 'none', organizationsEnabled: true } });
  try {
    const organizations = `/admin/realms/${otherRealm}/organizations`;
    await f.call(organizations, { method: 'POST', status: 201,
      data: { name: 'Another realm customer', alias: 'another-customer', enabled: true } });
    const [organization] = await f.call(organizations);
    await f.call(`/admin/realms/${otherRealm}/idp-setup-links`, { method: 'POST', status: 201,
      data: { organizationId: organization.id } });
    await page.goto(`${f.base}/realms/master/idp-setup/admin`);
    await login(page, 'admin', 'browser-fixture-only');
    await expect(page.getByRole('heading', { name: 'Links', exact: true })).toBeVisible();
    const grid = page.getByRole('grid', { name: 'Setup links', exact: true });
    const firstRow = grid.getByRole('row').filter({ has: page.getByText(f.realm, { exact: true }) });
    await expect(firstRow).toContainText('Test started');
    await expect(grid.getByRole('row').filter({ hasText: otherRealm })).toBeVisible();
    await firstRow.getByRole('button', { name: 'View details', exact: true }).click();
    await expect(page.getByRole('complementary', { name: 'Setup progress', exact: true })).toBeVisible();
    await expect(page.getByText(first.id, { exact: true })).toBeVisible();
    await expect(page.locator('body')).not.toContainText(first.setupUrl);
    await expect(page.locator('body')).not.toContainText(first.ticket);
  } finally {
    await f.call(`/admin/realms/${otherRealm}`, { method: 'DELETE', status: 204 });
  }
});

test.describe('realm-only notification history', () => {
  test.use({ scopeMode: 'realm' });
  test('an owner sees current-realm events without organization selection or organization support', async ({ page, f }) => {
    const link = await f.issue();
    await openLink(page, link);
    await wizardDraft(page, f);
    for (const number of [1, 2]) { const popup = await probe(page, number); await popup.close(); }
    await activate(page);
    await issuerPanel(page, f, true);
    const response = page.waitForResponse(result => new URL(result.url()).pathname.endsWith('/workspace/activity'));
    await page.getByRole('button', { name: 'Activity', exact: true }).click();
    const loaded = await response;
    expect(loaded.status()).toBe(200);
    const events = await loaded.json();
    expect(events.items.some(event => event.organization == null)).toBe(true);
    expect(events.items.every((event, index) => index === 0 || events.items[index - 1].createdAt >= event.createdAt)).toBe(true);
    expect(events.items.every(event => event.realm.name === f.realm)).toBe(true);
    const activity = page.getByRole('grid', { name: 'Setup activity', exact: true });
    await expect(activity).toContainText('Connection activated');
    await expect(activity).toContainText('Realm Connection (no orgs)');
    await activity.getByRole('row').filter({ hasText: 'Connection activated' }).getByRole('button', { name: 'View event', exact: true }).click();
    const detail = page.getByRole('complementary', { name: 'Activity details', exact: true });
    await expect(detail).toContainText(f.realm);
    await expect(detail).toContainText('Event organization');
    await expect(detail.locator('details')).not.toHaveAttribute('open');
    await detail.getByText('Notification delivery', { exact: true }).click();
    await expect(detail).toContainText('No notification deliveries for this event.');
  });
});
