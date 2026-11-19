import { test, expect } from '../support/fixtures.js';
import { openLink, sessionRequest } from '../support/ui.js';

test('shared providers cannot be listed, issued or rotated through a single-organization capability', async ({ browser, f }) => {
  const providers = `/admin/realms/${f.realm}/identity-provider/instances`;
  await f.call(providers, { method: 'POST', status: 201, data: {
    alias: 'shared-boundary', providerId: 'oidc', enabled: true, config: f.oidc,
  } });
  const target = (await f.providers())[0];
  const associate = organization => f.call(`/admin/realms/${f.realm}/organizations/${organization}/identity-providers`,
    { method: 'POST', status: 204, data: target.alias });
  await associate(f.org.id);
  const issue = { purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId,
    expirationSeconds: 3600, requireTwoSuccessfulTests: false };
  const link = await f.call(f.links, { method: 'POST', status: 201, data: issue });
  const recipient = await browser.newContext();
  try {
    const page = await recipient.newPage();
    await openLink(page, link);
    const draft = { providerType: 'oidc', rotation: { clientSecret: 'replacement-fixture-only' } };
    expect((await sessionRequest(page, f, '/draft', draft)).status).toBe(200);
    const session = (await sessionRequest(page, f, '')).session;
    await associate(f.other.id);
    const unchanged = await f.providers();
    const targets = await f.call(`${f.links}/targets?organizationId=${f.org.id}`, { token: f.delegatedToken });
    expect(targets.some(item => item.id === target.internalId || item.alias === target.alias)).toBe(false);
    await f.call(`${f.links}/targets/${target.internalId}?organizationId=${f.org.id}`, { token: f.delegatedToken, status: 404 });
    await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403, data: issue });
    const sharedUpdate = await f.call(f.links, { method: 'POST', status: 201, data: issue });
    expect([...sharedUpdate.organizationIds].sort()).toEqual([f.org.id, f.other.id].sort());
    for (const [route, data] of [['draft', draft], ['activate', { acceptUntestedRisk: true }]]) {
      const response = await recipient.request.post(`${f.wizard}/session/${route}`, {
        data, headers: { 'X-IDP-Setup-CSRF': session.csrfToken },
      });
      expect(response.status(), route).toBe(409);
    }
    expect(await f.providers()).toEqual(unchanged);
  } finally { await recipient.close(); }
});
