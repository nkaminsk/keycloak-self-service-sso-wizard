import { test as base, expect, Fixture } from '../support/fixtures.js';
import { startStack } from '../support/stack.js';
import { issuerPanel, openLink, sessionRequest } from '../support/ui.js';
import { maintenancePolicy, runCreation, runUpdate, seedNativeTarget, scopeQuery } from '../support/scoped-flows.js';

const test = base.extend({
  scopeMode: ['organization', { option: true }],
  f: async ({ stack, scopeMode }, use) => {
    const fixture = new Fixture(stack);
    try { await fixture.init({ organizations: scopeMode === 'organization' }); await use(fixture); }
    finally { if (fixture.token) await fixture.dispose(); }
  },
});

for (const mode of ['realm', 'organization']) test.describe(`${mode} mode`, () => {
  test.use({ scopeMode: mode });
  for (const provider of ['oidc', 'saml']) {
    test(`${provider} native creation: strict pair, zero proof users, activation and account reuse`, async ({ browser, page, f }, info) => {
      const recipient = await browser.newContext();
      try {
        const wizard = await recipient.newPage();
        const evidence = await runCreation({ owner: page, wizard, browser, f, provider });
        await info.attach('native-user-and-scope-evidence', { body: JSON.stringify(evidence, null, 2), contentType: 'application/json' });
      } finally { await recipient.close(); }
    });
    for (const purpose of ['ROTATE_CREDENTIALS', 'MAINTAIN']) test(`${provider} ${purpose}: strict proof updates the original native target`, async ({ browser, page, f }, info) => {
      const recipient = await browser.newContext();
      try {
        const evidence = await runUpdate({ owner: page, wizard: await recipient.newPage(), browser, f, provider, purpose });
        await info.attach('native-update-evidence', { body: JSON.stringify(evidence, null, 2), contentType: 'application/json' });
      } finally { await recipient.close(); }
    });
  }

  test('scope authorization, discovery and SCIM absence remain enforced', async ({ browser, page, f }) => {
    const target = await seedNativeTarget(f, 'oidc');
    const rawUpdate = { purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId, requireTwoSuccessfulTests: true };
    await f.call(`${f.links}/provisioning/organizations/foreign/connections`, { status: 404 });
    const inspection = `${f.links}/targets/${target.internalId}/inspection`;
    if (f.org) {
      expect((await f.call(`${f.links}/targets`)).some(item => item.id === target.internalId)).toBe(false);
      await f.call(inspection, { status: 404 });
      await f.call(inspection + scopeQuery(f), { token: f.delegatedToken });
      await f.call(`${f.links}/targets?organizationId=${f.other.id}`, { token: f.delegatedToken, status: 403 });
      const foreign = await seedNativeTarget({ ...f, org: f.other, call: f.call.bind(f), pin: f.pin.bind(f) }, 'oidc', 'foreign-provider');
      await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403, data: { ...rawUpdate, targetIdentityProviderId: foreign.internalId } });
    } else {
      expect(await f.call(`${f.links}/organizations`)).toEqual([]);
      expect(await f.call(`${f.links}/access`, { token: f.delegatedToken })).toMatchObject({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: false });
      for (const suffix of ['/targets', `/targets/${target.internalId}/inspection`, '/profiles']) await f.call(f.links + suffix, { token: f.delegatedToken, status: 403 });
      for (const purpose of ['CREATE', 'ROTATE_CREDENTIALS', 'MAINTAIN']) await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403,
        data: purpose === 'CREATE' ? { purpose } : { ...rawUpdate, purpose } });
      const ownerLink = await f.call(f.links, { method: 'POST', status: 201, data: rawUpdate });
      await f.call(`${f.links}/${ownerLink.id}`, { method: 'DELETE', token: f.delegatedToken, status: 403 });
      expect((await f.call(f.links, { token: f.delegatedToken })).items).toEqual([]);
      const delegated = await browser.newContext();
      try {
        const panel = await delegated.newPage(); await issuerPanel(panel, f);
        await expect(panel.getByTestId('create-link')).toHaveCount(0);
        await expect(panel.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true })).toHaveCount(0);
      } finally { await delegated.close(); }
    }
    await issuerPanel(page, f, true);
    await page.getByRole('button', { name: 'Links', exact: true }).click();
    await page.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true }).check();
    await expect(page.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true })).toBeChecked();
    await page.getByRole('button', { name: 'Create link', exact: true }).click();
    await expect(page.getByRole('dialog', { name: 'Create setup link', exact: true })
      .getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true })).toBeChecked();
    await expect(page.getByText(/SCIM|provisioning/i)).toHaveCount(0);
  });

  test('native scope reassociation invalidates an issued update before draft mutation', async ({ page, f }) => {
    const target = await seedNativeTarget(f, 'oidc');
    const request = { purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId, requireTwoSuccessfulTests: true };
    const link = await f.call(f.links, { method: 'POST', status: 201, data: request });
    await openLink(page, link);
    let foreign = f.other;
    if (!foreign) {
      const current = await f.call(`/admin/realms/${f.realm}`);
      await f.call(`/admin/realms/${f.realm}`, { method: 'PUT', status: 204, data: { ...current, organizationsEnabled: true } });
      test.skip(!(await f.call(`${f.links}/access`)).organizationsEnabled, 'Native organization feature is disabled; normal feature-on run covers reassociation.');
      await f.call(`/admin/realms/${f.realm}/organizations`, { method: 'POST', status: 201, data: { name: 'Reassociated customer', alias: 'reassociated', enabled: true } });
      [foreign] = await f.call(`/admin/realms/${f.realm}/organizations`);
    }
    await f.call(`/admin/realms/${f.realm}/organizations/${foreign.id}/identity-providers`, { method: 'POST', status: 204, data: target.alias });
    const before = await f.providers(), users = await f.federation();
    expect((await sessionRequest(page, f, '/target-inspection')).status).toBe(409);
    expect((await sessionRequest(page, f, '/draft', { providerType: 'oidc', rotation: { clientSecret: 'unapplied-fixture-secret' } })).status).toBe(409);
    expect(await f.providers()).toEqual(before); expect(await f.federation()).toEqual(users);
    if (f.org) {
      const replacement = await f.call(f.links, { method: 'POST', status: 201, data: request });
      expect([...replacement.organizationIds].sort()).toEqual([f.org.id, foreign.id].sort());
      await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403, data: request });
      expect((await f.call(`${f.links}/targets${scopeQuery(f)}`, { token: f.delegatedToken })).some(item => item.id === target.internalId)).toBe(false);
    }
  });
});

test.describe('realm mode profile boundaries', () => {
  test.use({ scopeMode: 'realm' });
  test('retired DNS policies are rejected while current realm profiles permit tested maintenance', { tag: '@server' }, async ({ f }) => {
    const target = await seedNativeTarget(f, 'oidc');
    await f.call(`${f.links}/profiles`, { method: 'POST', status: 400,
      data: { name: 'Retired domain requirements', policy: { ...maintenancePolicy('oidc'),
        domains: { verificationRequired: true, routingPublicationAllowed: true } } } });
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
      data: { name: 'Realm maintenance', policy: maintenancePolicy('oidc') } });
    for (const purpose of ['CREATE', 'MAINTAIN']) {
      const preview = await f.call(`${f.links}/profiles/${profile.id}/preview`, { method: 'POST',
        data: { purpose, revision: profile.revision } });
      expect(preview.policy.domains).toEqual({ verificationRequired: false, routingPublicationAllowed: false });
    }
    const issued = await f.call(f.links, { method: 'POST', status: 201, data: { purpose: 'MAINTAIN', targetIdentityProviderId: target.internalId,
      profileId: profile.id, profileRevision: profile.revision, requireTwoSuccessfulTests: true } });
    expect(issued.organizationId ?? null).toBeNull(); expect(issued.requireTwoSuccessfulTests).toBe(true);
    expect(await f.providers()).toHaveLength(1);
  });
});

const optout = base.extend({
  stack: [async ({}, use) => {
    const stack = await startStack({ realmWideLinks: false });
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
  f: async ({ stack }, use) => {
    const fixture = new Fixture(stack);
    try { await fixture.init({ organizations: false }); await use(fixture); }
    finally { if (fixture.token) await fixture.dispose(); }
  },
});
optout('realm mode deployment opt-out denies native owner issuance and hides the realm choice', async ({ page, f }) => {
  expect(await f.call(`${f.links}/access`)).toMatchObject({ platformOwner: true, realmWideAllowed: false, organizationsEnabled: false });
  await f.call(f.links, { method: 'POST', status: 403, data: { allowedProviderTypes: ['oidc'] } });
  const target = await seedNativeTarget(f, 'oidc');
  for (const purpose of ['ROTATE_CREDENTIALS', 'MAINTAIN']) await f.call(f.links, { method: 'POST', status: 403,
    data: { purpose, targetIdentityProviderId: target.internalId } });
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Links', exact: true }).click();
  await page.getByRole('button', { name: 'Create link', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  await expect(dialog.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true })).toHaveCount(0);
  await expect(dialog.getByText('No organizations available to you', { exact: true })).toBeVisible();
  const mutations = [];
  page.on('request', request => { if (request.method() === 'POST' && request.url().endsWith(f.links)) mutations.push(request); });
  await dialog.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(dialog.getByRole('alert')).toContainText('Select an available organization or realm association.');
  expect(mutations).toHaveLength(0);
});
