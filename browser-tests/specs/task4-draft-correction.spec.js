import { test, expect } from '../support/fixtures.js';
import { openLink, sessionRequest, login } from '../support/ui.js';

const policy = {
  schemaVersion: 1, allowedProtocols: ['oidc'], allowedProviderIds: ['generic-oidc'],
  allowedOidcAuthMethods: ['client_secret_post'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
  requireTwoSuccessfulTests: true, allowDraftCorrections: true, mappings: [],
  branding: { name: 'Fixture OIDC', logoAssetId: null, accent: '#006D77' },
  completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
  domains: { verificationRequired: false, routingPublicationAllowed: false },
};

test('owned draft correction keeps or replaces credential and invalidates prior proof', async ({ page, f }) => {
  const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
    data: { name: 'Correctable OIDC', policy } });
  const beforeUsers = await f.federation();
  const connectionDisplayName = 'Acme Workforce';
  const link = await f.issue('oidc', { profileId: profile.id, profileRevision: profile.revision, connectionDisplayName });
  await openLink(page, link);
  const draftInput = { providerType: 'oidc',
    oidc: { ...f.oidc, clientAuthMethod: 'client_secret_post' } };
  const created = await sessionRequest(page, f, '/draft', draftInput);
  expect(created.status).toBe(200);
  await f.pin('oidc', created.body.redirectUri);
  const nativeBefore = (await f.providers())[0];
  expect(nativeBefore.displayName).toBe(connectionDisplayName);
  const read = await sessionRequest(page, f, '/draft');
  expect(read.status).toBe(200);
  expect(read.body.draftRevision).toBe(created.body.draftRevision);
  expect(read.body.configuration).not.toHaveProperty('clientSecret');
  expect(read.body).not.toHaveProperty('testConfigurationDigest');
  expect(read.body).not.toHaveProperty('probeGeneration');
  expect(read.body.credentialPresent.clientSecret).toBe(true);
  expect(read.body).not.toHaveProperty('domain');
  expect(read.body.mappers).toEqual([]);
  const started = await sessionRequest(page, f, '/test', {});
  expect(started.status).toBe(200);
  const probe = await page.context().newPage();
  try {
    await probe.goto(started.body.testUrl);
    await login(probe, 'fixture-user');
    await expect(probe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
    await probe.goto(started.body.testReauthUrl);
    await login(probe, 'fixture-user');
    await expect(probe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
    expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
  } finally { await probe.close(); }
  const authorizationUrl = `${f.oidc.authorizationUrl}?fixture-correction=1`;
  const correctedInput = { ...draftInput,
    oidc: { ...draftInput.oidc, authorizationUrl, clientSecret: undefined } };
  // The link's issuer owns the display name; a correction cannot rename the connection.
  expect((await sessionRequest(page, f, '/draft', { expectedDraftRevision: read.body.draftRevision,
    credentialAction: 'KEEP', draft: { ...correctedInput, displayName: 'Renamed by customer' } }, { method: 'PUT' })).status).toBe(400);
  const keep = await sessionRequest(page, f, '/draft', { expectedDraftRevision: read.body.draftRevision,
    credentialAction: 'KEEP', draft: correctedInput }, { method: 'PUT' });
  expect(keep.status).toBe(200);
  expect(keep.body.draftRevision).toBe(read.body.draftRevision + 1);
  expect(keep.body.credentialPresent.clientSecret).toBe(true);
  expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: false })).status).toBe(409);
  const nativeKept = (await f.providers())[0];
  expect(nativeKept.internalId).toBe(nativeBefore.internalId);
  expect(nativeKept.alias).toBe(nativeBefore.alias);
  expect(nativeKept.config.clientSecret).toBe(nativeBefore.config.clientSecret);
  expect(nativeKept.config.authorizationUrl).toBe(authorizationUrl);
  expect(nativeKept.displayName).toBe(nativeBefore.displayName);
  const keepTest = await sessionRequest(page, f, '/test', {});
  expect(keepTest.status).toBe(200);
  const keepProbe = await page.context().newPage();
  try {
    await keepProbe.goto(keepTest.body.testUrl);
    await login(keepProbe, 'fixture-user');
    await expect(keepProbe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
  } finally { await keepProbe.close(); }
  const stale = await sessionRequest(page, f, '/draft', { expectedDraftRevision: read.body.draftRevision,
    credentialAction: 'KEEP', draft: correctedInput }, { method: 'PUT' });
  expect(stale.status).toBe(409);
  const replacement = 'new-literal-credential-for-draft';
  const replace = await sessionRequest(page, f, '/draft', { expectedDraftRevision: keep.body.draftRevision,
    credentialAction: 'REPLACE', draft: { ...correctedInput,
      oidc: { ...correctedInput.oidc, clientSecret: replacement } } }, { method: 'PUT' });
  expect(replace.status).toBe(200);
  expect(replace.body.draftRevision).toBe(keep.body.draftRevision + 1);
  const upstream = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`);
  await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`, { method: 'PUT', status: 204,
    data: { ...upstream, secret: replacement } });
  const replacementTest = await sessionRequest(page, f, '/test', {});
  expect(replacementTest.status).toBe(200);
  const replacementProbe = await page.context().newPage();
  try {
    await replacementProbe.goto(replacementTest.body.testUrl);
    await login(replacementProbe, 'fixture-user');
    await expect(replacementProbe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
  } finally { await replacementProbe.close(); }
  expect(await f.federation()).toEqual(beforeUsers);
});
