import { test, expect } from '../support/fixtures.js';

for (const provider of ['oidc', 'saml']) test(`${provider} retired DNS policies cannot create new invitations`, { tag: '@server' }, async ({ f }) => {
  const providers = await f.providers();
  const native = await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}`);
  const policy = {
    schemaVersion: 1, allowedProtocols: [provider], allowedProviderIds: [`generic-${provider}`],
    allowedOidcAuthMethods: ['client_secret_post', 'client_secret_basic'],
    defaultTtlSeconds: 3600, maxTtlSeconds: 3600, requireTwoSuccessfulTests: true, allowDraftCorrections: true,
    mappings: [], branding: { name: 'Fixture connection', logoAssetId: null, accent: '#006D77' },
    completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
    domains: { verificationRequired: true, routingPublicationAllowed: true },
  };
  await f.call(`${f.links}/profiles`, { method: 'POST', status: 400,
    data: { name: `Retired DNS ${provider}`, policy } });
  expect(await f.providers()).toEqual(providers);
  expect((await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}`)).domains).toEqual(native.domains);
});

test('removed DNS management routes expose no owner or recipient operations', { tag: '@server' }, async ({ f }) => {
  const domains = `${f.links}/organizations/${f.org.id}/domains`;
  await f.call(domains, { status: 404 });
  for (const action of ['challenge', 'verify', 'revoke', 'override', 'routing/provider'])
    await f.call(`${domains}/${action}`, { method: 'POST', data: {}, status: 404 });
  for (const action of ['', '/challenge', '/verify', '/routing'])
    await f.call(`${new URL(f.wizard).pathname}/session/domains${action}`, {
      method: action ? 'POST' : 'GET', token: null, ...(action ? { data: {} } : {}), status: 404,
    });
});
