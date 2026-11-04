import { test, expect } from '../support/fixtures.js';
import { issuerPanel, openLink, openConnectionUpdate, wizardDraft, probe, activate, sessionRequest } from '../support/ui.js';

const linkedProviders = (f, id) => f.call(`/admin/realms/${f.realm}/organizations/${id}/identity-providers`);

test('one invitation activates one native connection for every selected organization', async ({ page, f }) => {
  const organizationIds = [f.org.id, f.other.id];
  await f.call(f.links, { method: 'POST', status: 403, token: f.delegatedToken, data: { organizationIds } });
  await f.call(f.links, { method: 'POST', status: 400, data: {
    organizationId: f.org.id, organizationIds,
  } });
  const link = await f.call(f.links, { method: 'POST', status: 201, data: {
    organizationIds, allowedProviderTypes: ['oidc'], requireTwoSuccessfulTests: true,
  } });
  expect([...link.organizationIds].sort()).toEqual([...organizationIds].sort());
  expect(link.organizationDisplayName).toBe([f.org.name, f.other.name].sort().join(', '));
  const delegatedHistory = await f.call(`${f.links}?organizationId=${f.org.id}`, { token: f.delegatedToken });
  expect(delegatedHistory.items.some(item => item.id === link.id)).toBe(false);
  expect(delegatedHistory.total).toBe(0);
  await f.call(`${f.links}/${link.id}`, { method: 'DELETE', status: 403, token: f.delegatedToken });
  await openLink(page, link);
  await wizardDraft(page, f);
  expect(await linkedProviders(f, f.org.id)).toHaveLength(0);
  expect(await linkedProviders(f, f.other.id)).toHaveLength(0);
  for (const number of [1, 2]) { const popup = await probe(page, number); await popup.close(); }
  await activate(page);
  const providers = await f.providers();
  expect(providers).toHaveLength(1);
  expect(providers[0].config['kc.setup.delegated-updates']).toBe('true');
  expect(providers[0].config['kc.org.broker.login.hide-when-org-unknown']).toBe('true');
  for (const id of organizationIds) {
    expect((await linkedProviders(f, id)).map(item => item.alias)).toContain(providers[0].alias);
  }
});

test('adding organizations is additive, idempotent and requires every affected organization', async ({ page, f }) => {
  await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201,
    data: { alias: 'add-organizations', providerId: 'oidc', enabled: true, config: f.oidc } });
  const target = (await f.providers())[0];
  const route = `${f.links}/connections/${target.internalId}/organizations`;
  await f.call(route, { method: 'POST', status: 403, token: f.delegatedToken, data: { organizationIds: [f.org.id] } });
  await f.call(route, { method: 'POST', data: { organizationIds: [f.org.id] } });
  const before = await f.providers();
  await f.call(route, { method: 'POST', status: 403, token: f.delegatedToken,
    data: { organizationIds: [f.org.id, f.other.id] } });
  expect(await f.providers()).toEqual(before);
  expect(await linkedProviders(f, f.other.id)).toHaveLength(0);
  const added = await f.call(route, { method: 'POST', data: { organizationIds: [f.org.id, f.other.id] } });
  expect([...added.organizationIds].sort()).toEqual([f.org.id, f.other.id].sort());
  const repeated = await f.call(route, { method: 'POST', data: { organizationIds: [f.other.id, f.org.id] } });
  expect([...repeated.organizationIds].sort()).toEqual([...added.organizationIds].sort());
  const visible = await f.call(`${f.links}/connections?organizationId=${f.org.id}`, { token: f.delegatedToken });
  const partial = visible.items.find(item => item.id === target.internalId);
  expect(partial.organizationIds).toEqual([f.org.id]);
  expect(partial.updateAllowed).toBe(false);
  expect(partial.linkOrganizationsAllowed).toBe(false);
  const issued = await f.call(f.links, { method: 'POST', status: 201, data: {
    purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId,
  } });
  expect([...issued.organizationIds].sort()).toEqual([...added.organizationIds].sort());
  await f.call(f.links, { method: 'POST', status: 403, token: f.delegatedToken, data: {
    purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId,
  } });
  await issuerPanel(page, f, true);
  const dialog = await openConnectionUpdate(page, f, target);
  await expect(dialog.getByRole('region', { name: 'Connection organizations' })).toContainText(f.org.name);
  await expect(dialog.getByRole('region', { name: 'Connection organizations' })).toContainText(f.other.name);
  const responsePromise = page.waitForResponse(response => response.url().endsWith('/idp-setup-links') && response.request().method() === 'POST');
  await dialog.getByRole('button', { name: 'Create', exact: true }).click();
  const response = await responsePromise;
  expect(response.status()).toBe(201);
  expect((await response.json()).organizationIds.sort()).toEqual([...added.organizationIds].sort());
});

test('a delegate managing both organizations can create a shared invitation in the menu', async ({ page, f }) => {
  const client = (await f.call(`/admin/realms/${f.realm}/clients?clientId=admin-permissions`))[0];
  const authz = `/admin/realms/${f.realm}/clients/${client.id}/authz/resource-server`;
  const policy = (await f.call(`${authz}/policy`)).find(item => item.name === 'fixture issuer');
  await f.call(`${authz}/permission/scope`, { method: 'POST', status: 201, data: {
    name: 'second fixture organization', type: 'scope', logic: 'POSITIVE', decisionStrategy: 'UNANIMOUS',
    resourceType: 'Organizations', resources: [f.other.id], scopes: ['manage', 'view'], policies: [policy.id],
  } });
  await issuerPanel(page, f);
  await page.getByTestId('create-link').click();
  const dialog = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  await dialog.getByRole('checkbox', { name: f.org.name, exact: true }).check();
  await dialog.getByRole('checkbox', { name: f.other.name, exact: true }).check();
  await expect(dialog.getByRole('alert').filter({ hasText: /Could not load|access denied/i })).toHaveCount(0);
  const created = page.waitForResponse(response => response.url().endsWith('/idp-setup-links') && response.request().method() === 'POST');
  await dialog.getByRole('button', { name: 'Create', exact: true }).click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON().organizationId).toBeUndefined();
  expect(response.request().postDataJSON().organizationIds.sort()).toEqual([f.org.id, f.other.id].sort());
});

test('a missing organization prevents partial shared activation', async ({ page, f }) => {
  const link = await f.call(f.links, { method: 'POST', status: 201, data: {
    organizationIds: [f.org.id, f.other.id], allowedProviderTypes: ['oidc'],
  } });
  await openLink(page, link);
  await wizardDraft(page, f);
  await f.call(`/admin/realms/${f.realm}/organizations/${f.other.id}`, { method: 'DELETE', status: 204 });
  expect((await sessionRequest(page, f, '/activate', { hideOnLogin: true, acceptUntestedRisk: true })).status).not.toBe(200);
  expect(await linkedProviders(f, f.org.id)).toHaveLength(0);
  const providers = await f.providers();
  expect(providers.every(item => item.hideOnLogin === true)).toBe(true);
});
