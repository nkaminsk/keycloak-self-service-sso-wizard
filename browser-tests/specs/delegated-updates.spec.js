import { test, expect } from '../support/fixtures.js';
import { activate, applicationLogin, openLink, probe, sessionRequest, wizardDraft } from '../support/ui.js';
import { maintenancePolicy, seedNativeTarget } from '../support/scoped-flows.js';

for (const provider of ['oidc', 'saml']) {
  test(`${provider} native updates require IdP authority until the owner opts the connection into delegation`, async ({ page, f }) => {
    const target = await seedNativeTarget(f, provider);
    const path = `/admin/realms/${f.realm}/identity-provider/instances/${target.alias}`;
    expect(target.config).not.toHaveProperty('kc.setup.delegated-updates');
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
      data: { name: 'Owner-approved native maintenance', policy: maintenancePolicy(provider) } });
    const requests = ['ROTATE_CREDENTIALS', 'MAINTAIN'].map(purpose => ({ purpose,
      targetIdentityProviderId: target.internalId,
      ...(purpose === 'MAINTAIN' ? { profileId: profile.id, profileRevision: profile.revision } : {}) }));
    for (const data of requests) {
      await f.call(f.links, { method: 'POST', status: 403, token: f.delegatedToken, data });
      // The native owner retains access to an unmarked native connection.
      const issued = await f.call(f.links, { method: 'POST', status: 201, data });
      expect(issued.targetIdentityProviderAlias).toBe(target.alias);
    }
    await f.call(`${f.links}/connections/${target.internalId}/organizations`, {
      method: 'POST', status: 403, token: f.delegatedToken, data: { organizationIds: [f.org.id] } });
    const visible = await f.call(`${f.links}/connections?organizationId=${f.org.id}`, { token: f.delegatedToken });
    expect(visible.items.find(item => item.id === target.internalId)).toMatchObject({
      updateAllowed: false, linkOrganizationsAllowed: false });
    expect((await f.call(`${f.links}/targets?organizationId=${f.org.id}`, { token: f.delegatedToken }))
      .some(item => item.id === target.internalId)).toBe(false);
    expect(await f.call(path)).toEqual(target);
    expect(await f.providers()).toHaveLength(1);

    // Only an authenticated native owner changes the delegated-update marker.
    await f.call(path, { method: 'PUT', status: 204, data: { ...target,
      config: { ...target.config, 'kc.setup.delegated-updates': 'true' } } });
    let delegatedRotation;
    for (const data of requests) {
      const issued = await f.call(f.links, { method: 'POST', status: 201, token: f.delegatedToken, data });
      if (data.purpose === 'ROTATE_CREDENTIALS') delegatedRotation = issued;
    }
    await openLink(page, delegatedRotation);
    const optedIn = await f.call(path);
    const config = { ...optedIn.config };
    delete config['kc.setup.delegated-updates'];
    await f.call(path, { method: 'PUT', status: 204, data: { ...optedIn, config } });
    const before = await f.providers();
    const rotation = provider === 'oidc' ? { clientSecret: f.oidc.clientSecret }
      : { signingCertificates: f.saml.signingCertificates };
    expect((await sessionRequest(page, f, '/draft', { providerType: provider, rotation })).status).toBe(409);
    expect(await f.providers()).toEqual(before);
  });
}

test('optional OIDC rotation rejects risk acknowledgement and applies only after a real successful test', async ({ browser, page, f }) => {
  const target = await seedNativeTarget(f, 'oidc');
  const path = `/admin/realms/${f.realm}/identity-provider/instances/${target.alias}`;
  const existingUser = await applicationLogin(browser, f, target.alias);
  const before = await f.federation();
  const link = await f.call(f.links, { method: 'POST', status: 201, data: {
    purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId, requireTwoSuccessfulTests: false } });
  expect(link.requireTwoSuccessfulTests).toBe(false);
  const secret = 'optional-update-fixture-secret';
  const upstream = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`);
  await f.call(`/admin/realms/${f.idpRealm}/clients/${upstream.id}`, { method: 'PUT', status: 204,
    data: { ...upstream, secret } });
  await openLink(page, link);
  await wizardDraft(page, f, 'oidc', { rotation: true, secret });
  await expect(page.getByTestId('accept-untested-risk')).toHaveCount(0);
  await expect(page.getByTestId('activate')).toBeDisabled();
  expect(await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).toMatchObject({
    status: 409, body: { error: 'update_test_required' } });
  expect(await f.call(path)).toEqual(target);
  await (await probe(page, 1)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body).toMatchObject({ run: 1, verdict: 'STABLE_LIKELY' });
  expect(await f.federation()).toEqual(before);
  expect(await f.call(path)).toEqual(target);
  await activate(page);
  expect(await f.providers()).toHaveLength(1);
  expect((await f.call(path)).internalId).toBe(target.internalId);
  expect(await f.federation()).toEqual(before);
  expect(await applicationLogin(browser, f, target.alias)).toBe(existingUser);
  expect(await f.federation()).toEqual(before);
});

test('two independently tested OIDC updates cannot overwrite the first applied credential', async ({ browser, page, f }) => {
  test.setTimeout(240_000);
  const target = await seedNativeTarget(f, 'oidc');
  const path = `/admin/realms/${f.realm}/identity-provider/instances/${target.alias}`;
  const existingUser = await applicationLogin(browser, f, target.alias);
  const before = await f.federation();
  const request = { purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId,
    requireTwoSuccessfulTests: true };
  const first = await f.call(f.links, { method: 'POST', status: 201, data: request });
  const second = await f.call(f.links, { method: 'POST', status: 201, data: request });
  const upstreamPath = `/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`;
  const upstream = await f.call(upstreamPath);
  const replaceUpstreamSecret = secret => f.call(upstreamPath, { method: 'PUT', status: 204,
    data: { ...upstream, secret } });
  const secondContext = await browser.newContext();
  try {
    const other = await secondContext.newPage();
    const attempts = [[page, first, 'competing-first-fixture-secret'],
      [other, second, 'competing-second-fixture-secret']];
    for (const [wizard, link, secret] of attempts) {
      await replaceUpstreamSecret(secret);
      await openLink(wizard, link);
      await wizardDraft(wizard, f, 'oidc', { rotation: true, secret });
      await (await probe(wizard, 1)).close();
      await (await probe(wizard, 2)).close();
      expect((await sessionRequest(wizard, f, '/probe-result')).body).toMatchObject({
        run: 2, verdict: 'STABLE_CONFIRMED', subjectStable: true, sameUser: true });
      expect(await f.call(path)).toEqual(target);
      expect(await f.federation()).toEqual(before);
    }
    await replaceUpstreamSecret(attempts[0][2]);
    expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: false })).status).toBe(200);
    const applied = await f.call(path);
    const providers = await f.providers();
    // The second proof is real and current; only its now-stale live-target baseline prevents application.
    expect((await sessionRequest(other, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
    expect(await sessionRequest(other, f, '/activate', { acceptUntestedRisk: false })).toMatchObject({
      status: 409, body: { error: 'conflict' } });
    expect(await f.call(path)).toEqual(applied);
    expect(await f.providers()).toEqual(providers);
    expect(await f.federation()).toEqual(before);
    expect(await applicationLogin(browser, f, target.alias)).toBe(existingUser);
    expect(await f.federation()).toEqual(before);
  } finally { await secondContext.close(); }
});
