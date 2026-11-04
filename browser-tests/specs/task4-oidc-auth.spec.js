import { test, expect } from '../support/fixtures.js';
import { openLink, sessionRequest, login } from '../support/ui.js';

function oidcOnlyPolicy(method) {
  return {
    schemaVersion: 1, allowedProtocols: ['oidc'], allowedProviderIds: ['generic-oidc'],
    allowedOidcAuthMethods: [method], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
    requireTwoSuccessfulTests: true, allowDraftCorrections: true, mappings: [],
    branding: { name: 'Fixture OIDC', logoAssetId: null, accent: '#006D77' },
    completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
    domains: { verificationRequired: false, routingPublicationAllowed: false },
  };
}

for (const method of ['client_secret_post', 'client_secret_basic', 'client_secret_jwt']) {
  test(`native OIDC broker probe authenticates with ${method}`, async ({ page, f }) => {
    const upstream = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`);
    const secret = '0123456789abcdef0123456789abcdef';
    const upstreamAuth = method === 'client_secret_jwt' ? 'client-secret-jwt' : 'client-secret';
    await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`, {
      method: 'PUT', status: 204, data: {
        ...upstream, clientAuthenticatorType: upstreamAuth,
        secret: method === 'client_secret_jwt' ? secret : upstream.secret,
        attributes: upstream.attributes,
      },
    });
    if (method === 'client_secret_jwt') {
      const currentSecret = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}/client-secret`);
      expect(currentSecret.value).toBe(secret);
    }
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
      data: { name: `OIDC ${method}`, policy: oidcOnlyPolicy(method) } });
    const usersBefore = await f.federation();
    const link = await f.issue('oidc', { profileId: profile.id, profileRevision: profile.revision });
    await openLink(page, link);
    const requested = { ...f.oidc, clientAuthMethod: method,
      jwtAudience: method.endsWith('_jwt') ? 'ISSUER' : undefined,
      clientSecret: method === 'client_secret_jwt' ? secret : f.oidc.clientSecret };
    const draftResult = await sessionRequest(page, f, '/draft', {
      providerType: 'oidc', displayName: 'Fixture OIDC', oidc: requested,
    });
    expect(draftResult.status).toBe(200);
    const draft = draftResult.body;
    await f.pin('oidc', draft.redirectUri);
    const providers = await f.providers();
    expect(providers).toHaveLength(1);
    expect(providers[0].config.clientAuthMethod).toBe(method);
    if (method.endsWith('_jwt')) expect(providers[0].config.clientAssertionSigningAlg)
      .toBe('HS256');
    const started = await sessionRequest(page, f, '/test', {});
    expect(started.status).toBe(200);
    const probe = await page.context().newPage();
    try {
      await probe.goto(started.body.testUrl);
      await login(probe, 'fixture-user');
      await expect(probe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
      const result = await sessionRequest(page, f, '/probe-result');
      expect(result.body.available).toBe(true);
      expect(result.body.verdict).toBe('STABLE_LIKELY');
      await probe.goto(started.body.testReauthUrl);
      await login(probe, 'fixture-user');
      await expect(probe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
      expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
      expect(await f.federation()).toEqual(usersBefore);
    } finally { await probe.close(); }
  });
}


test('private-key JWT cannot grant realm signing authority through a profile or draft', async ({ page, f }) => {
  await f.call(`${f.links}/profiles`, { method: 'POST', status: 400,
    data: { name: 'Unsupported realm signer', policy: oidcOnlyPolicy('private_key_jwt') } });
  const link = await f.issue('oidc'); await openLink(page, link);
  const before = await f.providers();
  const rejected = await sessionRequest(page, f, '/draft', { providerType: 'oidc', oidc: {
    ...f.oidc, clientSecret: undefined, clientAuthMethod: 'private_key_jwt', jwtAudience: 'ISSUER',
  } });
  expect(rejected.status).toBe(400);
  expect(await f.providers()).toEqual(before);
  expect(JSON.stringify(rejected.body)).not.toMatch(/publicJwksUrl|publicJwkKeyId/);
});
