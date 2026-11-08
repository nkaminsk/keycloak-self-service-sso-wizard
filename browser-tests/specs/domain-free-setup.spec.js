import { test, expect } from '../support/fixtures.js';
import { login, openLink, sessionRequest } from '../support/ui.js';

test('a domainless organization connects through minimum requests without publishing native domain routing', async ({ page, f }) => {
  const organizationPath = `/admin/realms/${f.realm}/organizations/${f.org.id}`;
  await f.call(organizationPath, { method: 'PUT', status: 204, data: { ...f.org, domains: [] } });
  expect((await f.call(organizationPath)).domains ?? []).toEqual([]);

  // Scope authority and explicit legacy domain inputs still fail closed.
  await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403,
    data: { organizationId: f.other.id } });
  await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 400,
    data: { organizationId: f.org.id, allowedDomains: ['other.example'] } });
  const link = await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 201,
    data: { organizationId: f.org.id } });
  expect(link.organizationId).toBe(f.org.id);
  expect(link).not.toHaveProperty('allowedDomains');
  await openLink(page, link);

  const input = { providerType: 'oidc', oidc: f.oidc };
  expect((await sessionRequest(page, f, '/draft', input, { noCsrf: true })).status).toBe(404);
  expect((await sessionRequest(page, f, '/draft', { ...input,
    organizationSettings: { domain: 'other.example' } })).status).toBe(400);
  expect(await f.providers()).toHaveLength(0);
  const created = await sessionRequest(page, f, '/draft', input);
  expect(created.status).toBe(200);
  await f.pin('oidc', created.body.redirectUri);
  expect(await f.call(`${organizationPath}/identity-providers`)).toHaveLength(0);

  expect((await sessionRequest(page, f, '/activate', { domain: 'other.example', acceptUntestedRisk: true })).status).toBe(400);
  expect((await sessionRequest(page, f, '/activate', {})).status).toBe(409);
  const usersBefore = await f.federation();
  const started = await sessionRequest(page, f, '/test', {});
  expect(started.status).toBe(200);
  const probe = await page.context().newPage();
  try {
    for (const url of [started.body.testUrl, started.body.testReauthUrl]) {
      await probe.goto(url);
      await login(probe, 'fixture-user');
      await expect(probe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
    }
  } finally { await probe.close(); }
  expect((await sessionRequest(page, f, '/probe-result')).body).toMatchObject({
    run: 2, verdict: 'STABLE_CONFIRMED', subjectStable: true, sameUser: true,
  });
  expect(await f.federation()).toEqual(usersBefore);
  expect(await sessionRequest(page, f, '/activate', {})).toMatchObject({ status: 200,
    body: { activated: true, linkedToOrganization: true } });

  const providers = await f.providers();
  expect(providers).toHaveLength(1);
  const provider = providers[0];
  expect(provider.organizationLinks).toEqual([expect.objectContaining({ organizationId: f.org.id })]);
  expect((await f.call(`${organizationPath}/identity-providers`)).map(item => item.alias)).toEqual([provider.alias]);
  expect(await f.call(`/admin/realms/${f.realm}/organizations/${f.other.id}/identity-providers`)).toHaveLength(0);
  expect((await f.call(organizationPath)).domains ?? []).toEqual([]);
  expect(provider).not.toHaveProperty('organizationDomain');
  expect(provider.config['kc.setup.delegated-updates']).toBe('true');
  expect(provider.config['kc.org.broker.login.hide-when-org-unknown']).toBe('true');
  for (const key of ['organizationDomain', 'kc.org.domain', 'kc.org.broker.redirect.mode.email-matches',
    'kc.setup.selected.domain', 'kc.setup.link.id']) {
    expect(provider.config).not.toHaveProperty(key);
  }
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Your connection is active.', exact: true })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Domain ownership', exact: true })).toHaveCount(0);
});
