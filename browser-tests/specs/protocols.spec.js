import { test, expect, transient } from '../support/fixtures.js';
import { openLink, wizardDraft, probe, sessionRequest, issuerPanel, issueInUi, activate, applicationLogin } from '../support/ui.js';

test('changing the SAML identity while preserving email fails; a fresh stable pair recovers', async ({ page, f }) => {
  await openLink(page, await f.issue('saml'));
  await wizardDraft(page, f, 'saml', { principal: 'ATTRIBUTE' });
  await (await probe(page, 1)).close();
  const user = await f.call(`/admin/realms/${f.idpRealm}/users/${f.fixtureUser.id}`);
  await f.call(`/admin/realms/${f.idpRealm}/users/${f.fixtureUser.id}`, { method: 'PUT', status: 204,
    data: { ...user, attributes: { employeeId: ['changed-employee-id'] } } });
  await (await probe(page, 2)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('TRANSIENT_CONFIRMED');
  await expect(page.getByTestId('activate')).toBeDisabled();
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
  await (await probe(page, 1)).close();
  await (await probe(page, 2)).close();
  await expect(page.getByTestId('activate')).toBeEnabled();
  expect(await f.users()).toHaveLength(1);
});

for (const [kind, attributes] of [['missing', {}], ['blank', { employeeId: [' '] }],
  ['multiple', { employeeId: ['one', 'two'] }]]) {
  test(`SAML ${kind} identity attribute cannot create successful proof or users`, async ({ page, f }) => {
    const user = await f.call(`/admin/realms/${f.idpRealm}/users/${f.fixtureUser.id}`);
    await f.call(`/admin/realms/${f.idpRealm}/users/${f.fixtureUser.id}`, { method: 'PUT', status: 204,
      data: { ...user, attributes } });
    await openLink(page, await f.issue('saml'));
    await wizardDraft(page, f, 'saml', { principal: 'ATTRIBUTE' });
    const popupPromise = page.context().waitForEvent('page');
    await page.getByTestId('run-probe-1').click();
    const popup = await popupPromise;
    const responsePromise = popup.waitForResponse(r => r.url().includes('/broker/') && r.url().includes('/endpoint')
      && r.request().method() === 'POST');
    const { login } = await import('../support/ui.js');
    await login(popup, 'fixture-user');
    const response = await responsePromise;
    if (kind === 'multiple') {
      // Native SAML accepts its first value; the extension rejects the ambiguity in the probe flow.
      expect(response.status()).toBe(302);
      await expect(popup.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
      const result = (await sessionRequest(page, f, '/probe-result')).body;
      expect(result.verdict).toBe('SUSPECT');
      expect(result.messageCode).toBe('invalid_identifier');
      await expect(page.getByTestId('activate')).toBeDisabled();
    } else {
      expect(response.status()).toBeGreaterThanOrEqual(400);
      expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
    }
    expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
    expect(await f.users()).toHaveLength(1);
    await popup.close();
  });
}

test('a stable SAML attribute works with a transient NameID', async ({ page, f }) => {
  await f.call(`/admin/realms/${f.idpRealm}/clients/${f.samlClient.id}`, { method: 'PUT', status: 204,
    data: { ...f.samlClient, attributes: { ...f.samlClient.attributes, saml_name_id_format: 'transient' } } });
  await openLink(page, await f.issue('saml'));
  await wizardDraft(page, f, 'saml', { principal: 'ATTRIBUTE', nameId: transient });
  await (await probe(page, 1)).close();
  await (await probe(page, 2)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
  expect(await f.users()).toHaveLength(1);
});

test('unsigned SAML responses fail native signature verification before probe proof', async ({ page, f }) => {
  await f.call(`/admin/realms/${f.idpRealm}/clients/${f.samlClient.id}`, { method: 'PUT', status: 204,
    data: { ...f.samlClient, attributes: { ...f.samlClient.attributes,
      'saml.assertion.signature': 'false', 'saml.server.signature': 'false' } } });
  await openLink(page, await f.issue('saml'));
  await wizardDraft(page, f, 'saml');
  const popupPromise = page.context().waitForEvent('page');
  await page.getByTestId('run-probe-1').click();
  const popup = await popupPromise;
  const responsePromise = popup.waitForResponse(r => r.url().includes('/broker/') && r.url().includes('/endpoint')
    && r.request().method() === 'POST');
  const { login } = await import('../support/ui.js');
  await login(popup, 'fixture-user');
  expect((await responsePromise).status()).toBeGreaterThanOrEqual(400);
  expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
  expect(await f.users()).toHaveLength(1);
  await popup.close();
});

for (const provider of ['oidc', 'saml']) {
  test(`${provider} credential rotation uses two fresh tests and changes only credentials`, async ({ browser, page, f }) => {
    await issuerPanel(page, f);
    const creation = await issueInUi(page, f, provider);
    const recipient = await browser.newContext();
    try {
      let wizard = await recipient.newPage();
      await openLink(wizard, creation);
      await wizardDraft(wizard, f, provider);
      await (await probe(wizard, 1)).close();
      await (await probe(wizard, 2)).close();
      await activate(wizard);
      const target = (await f.providers())[0];
      const liveUserId = await applicationLogin(browser, f, target.alias);
      const beforeProbe = await f.federation();
      const mapperPath = `/admin/realms/${f.realm}/identity-provider/instances/${target.alias}/mappers`;
      const mappers = await f.call(mapperPath);
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
      const rotation = await issueInUi(page, f, provider, target);
      let secret, certificate;
      if (provider === 'oidc') {
        secret = 'rotated-fixture-secret';
        const client = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`);
        await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`, { method: 'PUT', status: 204,
          data: { ...client, secret } });
      } else {
        const realm = await f.call(`/admin/realms/${f.idpRealm}`);
        await f.call(`/admin/realms/${f.idpRealm}/components`, { method: 'POST', status: 201, data: {
          name: 'rotated fixture signing key', parentId: realm.id, providerId: 'rsa-generated',
          providerType: 'org.keycloak.keys.KeyProvider', config: { priority: ['200'], active: ['true'],
            enabled: ['true'], algorithm: ['RS256'], keySize: ['2048'] },
        } });
        const descriptor = await (await fetch(`${f.base}/realms/${f.idpRealm}/protocol/saml/descriptor`)).text();
        const keys = await f.call(`/admin/realms/${f.idpRealm}/keys`);
        const active = keys.keys.find(k => k.kid === keys.active.RS256);
        certificate = active.certificate;
        expect(descriptor.replace(/\s/g, '')).toContain(certificate);
        expect(certificate).not.toBe(f.saml.signingCertificates[0]);
      }
      await wizard.close();
      wizard = await recipient.newPage();
      await openLink(wizard, rotation);
      await wizardDraft(wizard, f, provider, { rotation: true, secret, certificate });
      expect((await f.providers()).find(p => p.alias === target.alias)).toEqual(target);
      if (provider === 'oidc') {
        // Verify the live connection still uses the old credential; native REST masks secret values.
        const client = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`);
        await f.call(`/admin/realms/${f.idpRealm}/clients/${client.id}`, { method: 'PUT', status: 204,
          data: { ...client, secret: f.oidc.clientSecret } });
        expect(await applicationLogin(browser, f, target.alias)).toBe(liveUserId);
        await f.call(`/admin/realms/${f.idpRealm}/clients/${client.id}`, { method: 'PUT', status: 204,
          data: { ...client, secret } });
      }
      expect((await sessionRequest(wizard, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
      await (await probe(wizard, 1)).close();
      expect((await sessionRequest(wizard, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
      await wizard.reload();
      await (await probe(wizard, 2)).close();
      expect((await f.providers()).find(p => p.alias === target.alias)).toEqual(target);
      await activate(wizard);
      const after = (await f.providers())[0];
      const key = provider === 'oidc' ? 'clientSecret' : 'signingCertificate';
      if (provider === 'saml') expect(after.config[key]).toBe(certificate);
      else expect(after.config[key]).toBeTruthy(); // Successful native logins below verify the replacement.
      const withoutCredentials = p => ({ ...p, config: Object.fromEntries(
        Object.entries(p.config).filter(([key]) => !['clientSecret', 'signingCertificate', 'validatingX509Certs'].includes(key))) });
      expect(withoutCredentials(after)).toEqual(withoutCredentials(target));
      expect(await f.call(mapperPath)).toEqual(mappers);
      expect(await f.providers()).toHaveLength(1);
      expect(await f.federation()).toEqual(beforeProbe);
      const userId = await applicationLogin(browser, f, target.alias);
      expect(userId).toBe(liveUserId);
      expect(await applicationLogin(browser, f, target.alias)).toBe(userId);
      expect(await f.users()).toHaveLength(2);
    } finally { await recipient.close(); }
  });
}
