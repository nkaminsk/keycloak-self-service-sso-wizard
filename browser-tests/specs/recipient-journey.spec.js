import { test as base, expect } from '../support/fixtures.js';
import { startStack } from '../support/stack.js';
import { openLink, wizardDraft, probe, activate, sessionRequest, applicationLogin } from '../support/ui.js';

// Real URL discovery needs public frontchannel URLs and container-local backchannels.
// Keep this explicit hostname fixture confined to these import journeys.
const test = base.extend({
  stack: [async ({}, use, workerInfo) => {
    const stack = await startStack({ dynamicBackchannel: true });
    console.log(`Candidate ${stack.image}; browser ${workerInfo.project.name}; optimized/${process.env.IDP_BROWSER_DB || 'postgres'}; dynamic backchannel; ${stack.project}`);
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});

async function registerBeforeCredentials(page, f, provider) {
  await openLink(page, await f.issue(provider));
  await page.getByTestId('next').click();
  const registration = await sessionRequest(page, f, `/registration/${provider}`);
  expect(registration.status).toBe(200);
  const planned = registration.body;
  expect(planned).toMatchObject({ providerType: provider, temporaryTestCallback: false });
  await expect(page.getByTestId('redirect-uri').locator('input')).toHaveValue(planned.redirectUri);
  await expect(page.getByTestId('client-secret')).toHaveCount(0);
  expect(await f.providers(), 'copying registration values must not save a hidden draft').toHaveLength(0);
  expect((await sessionRequest(page, f, `/registration/${provider}`)).body).toEqual(planned);
  if (provider === 'saml') {
    expect(planned.entityId).toBe(`${f.base}/realms/${f.realm}`);
    await expect(page.getByTestId('sp-entity-id').locator('input')).toHaveValue(planned.entityId);
  } else expect(planned.entityId ?? null).toBeNull();
  await f.pin(provider, planned.redirectUri);
  await page.getByTestId('next').click();
  return planned;
}

test('failed URL import keeps the configuration editable without creating a draft', async ({ page, f }) => {
  await registerBeforeCredentials(page, f, 'oidc');
  const url = `http://127.0.0.1:8080${f.stack.path}/realms/${f.idpRealm}/not-a-discovery-document`;
  await page.getByTestId('metadata-url').fill(url);
  await page.getByTestId('client-id').fill(f.oidc.clientId);
  await page.getByTestId('client-secret').fill(f.oidc.clientSecret);
  const fetched = page.waitForResponse(r => r.url().endsWith('/session/import-metadata') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  expect((await fetched).status()).toBeGreaterThanOrEqual(400);
  await expect(page.getByTestId('metadata-url')).toHaveValue(url);
  await expect(page.locator('.sso-error-summary')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Map claims' })).toHaveCount(0);
  expect(await f.providers()).toHaveLength(0);
});

test('manual SAML HTTP POST binding reaches the native provider in both sign-ins', async ({ page, f }) => {
  await openLink(page, await f.issue('saml'));
  await wizardDraft(page, f, 'saml', { requestBinding: 'HTTP_POST' });
  const requests = [];
  page.context().on('request', request => {
    if (request.url().split('?')[0] === f.saml.singleSignOnServiceUrl) {
      const parameters = request.method() === 'POST' ? new URLSearchParams(request.postData() || '') : new URL(request.url()).searchParams;
      if (parameters.has('SAMLRequest')) requests.push(request.method());
    }
  });
  const before = await f.federation();
  await (await probe(page, 1)).close();
  await (await probe(page, 2)).close();
  expect(requests).toEqual(['POST', 'POST']);
  expect(await f.federation()).toEqual(before);
  await activate(page);
  expect((await f.providers())[0].config.postBindingAuthnRequest).toBe('true');
});

async function saveAndConfirm(page, browser, f, provider, planned) {
  await expect(page.getByRole('heading', { name: 'Map claims' })).toBeVisible();
  const saved = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  const response = await saved;
  expect(response.status()).toBe(200);
  expect((await response.json()).redirectUri).toBe(planned.redirectUri);
  const hidden = (await f.providers())[0];
  expect(planned.redirectUri).toBe(`${f.base}/realms/${f.realm}/broker/${hidden.alias}/endpoint`);
  const usersBefore = await f.federation();
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
  await (await probe(page, 1)).close();
  await expect(page.getByTestId('activate')).toBeDisabled();
  await (await probe(page, 2)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body).toMatchObject({
    run: 2, verdict: 'STABLE_CONFIRMED', subjectStable: true, sameUser: true,
  });
  expect(await f.federation()).toEqual(usersBefore);
  await activate(page);
  const live = (await f.providers())[0];
  expect(live.alias).toBe(hidden.alias);
  expect(live.internalId).toBe(hidden.internalId);
  expect(live.config['kc.setup.link.id']).toBeUndefined();
  expect(planned.redirectUri).toBe(`${f.base}/realms/${f.realm}/broker/${live.alias}/endpoint`);
  const userId = await applicationLogin(browser, f, live.alias);
  expect(await applicationLogin(browser, f, live.alias)).toBe(userId);
  expect(await f.federation()).toHaveLength(usersBefore.length + 1);
}

for (const provider of ['oidc', 'saml']) {
  test(`${provider} URL import uses the early registered callback through real tests and application sign-in`, async ({ page, browser, f }) => {
    const planned = await registerBeforeCredentials(page, f, provider);
    const suffix = provider === 'oidc' ? '.well-known/openid-configuration' : 'protocol/saml/descriptor';
    // The disposable server fetches its own real upstream realm. Development mode permits
    // loopback HTTP; realm frontendUrl publishes the browser-facing fixture address.
    const url = `http://127.0.0.1:8080${f.stack.path}/realms/${f.idpRealm}/${suffix}`;
    await expect(page.getByTestId('metadata-url')).toHaveAttribute('required', '');
    await page.getByTestId('metadata-url').fill(url);
    if (provider === 'oidc') {
      await page.getByTestId('client-id').fill(f.oidc.clientId);
      await page.getByTestId('client-secret').fill(f.oidc.clientSecret);
    }
    const fetched = page.waitForResponse(r => r.url().endsWith('/session/import-metadata') && r.request().method() === 'POST');
    await page.getByTestId('next').click();
    const imported = await fetched;
    expect(imported.request().postDataJSON()).toEqual({ providerType: provider, url });
    expect(imported.status()).toBe(200);
    const { document } = await imported.json();
    if (provider === 'oidc') expect(JSON.parse(document)).toMatchObject({
      issuer: f.oidc.issuer, authorization_endpoint: f.oidc.authorizationUrl,
      token_endpoint: f.oidc.tokenUrl, userinfo_endpoint: f.oidc.userInfoUrl, jwks_uri: f.oidc.jwksUrl,
    });
    else expect(document).toContain(f.saml.entityId);
    await saveAndConfirm(page, browser, f, provider, planned);
  });

  test(`${provider} uploaded metadata remains a working alternative to URL import`, async ({ page, browser, f }) => {
    const planned = await registerBeforeCredentials(page, f, provider);
    await page.getByTestId('metadata-source-document').click();
    const document = provider === 'oidc' ? JSON.stringify({
      issuer: f.oidc.issuer, authorization_endpoint: f.oidc.authorizationUrl,
      token_endpoint: f.oidc.tokenUrl, userinfo_endpoint: f.oidc.userInfoUrl, jwks_uri: f.oidc.jwksUrl,
    }) : await (await fetch(`${f.saml.entityId}/protocol/saml/descriptor`)).text();
    await page.locator('input[type="file"]').setInputFiles({
      name: provider === 'oidc' ? 'openid-configuration.json' : 'idp-metadata.xml',
      mimeType: provider === 'oidc' ? 'application/json' : 'application/xml', buffer: Buffer.from(document),
    });
    await expect(page.locator('textarea#metadata-xml')).toHaveValue(document);
    if (provider === 'oidc') {
      await page.getByTestId('client-id').fill(f.oidc.clientId);
      await page.getByTestId('client-secret').fill(f.oidc.clientSecret);
    }
    await page.getByTestId('next').click();
    await saveAndConfirm(page, browser, f, provider, planned);
  });

  test(`${provider} missing required claim is explained and rejects activation until corrected and retested`, async ({ page, f }) => {
    const base = await f.mappingProfile();
    const email = base.policy.mappings.find(rule => rule.target === 'email');
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201, data: {
      name: 'Required email fixture', policy: { ...base.policy, mappings: [{ ...email, required: true,
        defaultSourceByProtocol: { ...email.defaultSourceByProtocol,
          [provider]: { ...email.defaultSourceByProtocol[provider], name: 'missing-required-email' } },
      }] },
    } });
    const link = await f.issue(provider, { profileId: profile.id, profileRevision: profile.revision, requireTwoSuccessfulTests: true });
    await openLink(page, link);
    await wizardDraft(page, f, provider);
    const before = await f.federation();
    await (await probe(page, 1)).close();
    await (await probe(page, 2)).close();
    const proof = (await sessionRequest(page, f, '/probe-result')).body;
    expect(proof).toMatchObject({ requiredClaimsPassed: false, messageCode: 'required_claims_missing' });
    const events = (await f.call(`${f.links}/integrations/events?max=100`)).filter(event => event.resourceId === link.id);
    expect(events.some(event => event.status === 'FAILED')).toBe(true);
    expect(events.some(event => event.status === 'COMPLETED')).toBe(false);
    expect(proof.details.map(details => details.run)).toEqual([1, 2]);
    expect(JSON.stringify(proof.details)).toContain('person@acme.example');
    const failedDetails = page.locator('details.sso-test-details').last();
    await expect(failedDetails).toHaveAttribute('open', '');
    await expect(failedDetails).toContainText('person@acme.example');
    await expect(page.getByTestId('probe-2-result')).toContainText(/required.*(claim|mapping)/i);
    await expect(page.getByTestId('probe-2-result')).not.toContainText('The test completed.');
    await expect(page.getByTestId('activate')).toBeDisabled();
    const denied = await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true });
    expect(denied.status).toBe(409);
    expect(denied.body).toMatchObject({ error: 'conflict' });
    expect(await f.federation()).toEqual(before);
    await page.getByRole('button', { name: 'Edit draft settings' }).click();
    await page.getByTestId('next').click();
    const source = page.getByRole('textbox', { name: 'Email source', exact: true });
    await expect(source).toHaveAttribute('required', '');
    await source.fill('email');
    const correction = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'PUT');
    await page.getByTestId('next').click();
    expect((await correction).status()).toBe(200);
    expect((await sessionRequest(page, f, '/probe-result')).body.details ?? []).toEqual([]);
    await (await probe(page, 1)).close();
    await (await probe(page, 2)).close();
    expect((await sessionRequest(page, f, '/probe-result')).body).toMatchObject({
      requiredClaimsPassed: true, verdict: 'STABLE_CONFIRMED',
    });
    expect(await f.federation()).toEqual(before);
    await activate(page);
  });
}
