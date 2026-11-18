import { test, expect, persistent, transient } from '../support/fixtures.js';
import { openLink, probe, activate, sessionRequest, applicationLogin } from '../support/ui.js';

test('displayed SAML SP metadata configures the upstream application and survives wizard recovery', async ({ page, browser, f }) => {
  await openLink(page, await f.issue('saml'));
  await page.getByTestId('next').click();
  await expect(page.getByTestId('sp-metadata')).toHaveCount(0);
  await page.getByTestId('next').click();
  await page.getByTestId('metadata-mode-manual').click();
  await page.getByTestId('entity-id').fill(f.saml.entityId);
  await page.getByTestId('sso-url').fill(f.saml.singleSignOnServiceUrl);
  await page.locator('textarea#signing-certificate').fill(f.saml.signingCertificates[0]);
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  const callback = await page.getByTestId('redirect-uri').locator('input').inputValue();
  const metadataUrl = await page.getByTestId('sp-metadata').locator('input').inputValue();
  expect(metadataUrl).toBe(`${callback}/descriptor`);
  expect(new URL(metadataUrl).pathname).toContain(`/realms/${f.realm}/broker/`);
  const metadataResponse = await page.request.get(metadataUrl);
  expect(metadataResponse.status()).toBe(200);
  const metadata = await metadataResponse.text();
  expect(metadata).toContain('SPSSODescriptor');
  expect(metadata).not.toContain('IDPSSODescriptor');
  // Import the document a customer actually sees. Do not register a guessed or fixture-supplied callback.
  const converted = await fetch(`${f.base}/admin/realms/${f.idpRealm}/client-description-converter`, {
    method: 'POST', headers: { Authorization: `Bearer ${f.token}`, 'Content-Type': 'application/xml' }, body: metadata,
  });
  expect(converted.status).toBe(200);
  const imported = await converted.json();
  expect(imported.protocol).toBe('saml');
  expect(imported.clientId).toBe(`${f.base}/realms/${f.realm}`);
  expect(imported.redirectUris).toContain(callback);
  const upstreamPath = `/admin/realms/${f.idpRealm}/clients/${f.samlClient.id}`;
  const upstream = await f.call(upstreamPath);
  await f.call(upstreamPath, { method: 'PUT', status: 204, data: { ...upstream,
    redirectUris: imported.redirectUris, attributes: { ...upstream.attributes, ...imported.attributes },
  } });
  await page.reload();
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  await expect(page.getByTestId('sp-metadata').locator('input')).toHaveValue(metadataUrl);
  await expect(page.getByTestId('redirect-uri').locator('input')).toHaveValue(callback);
  const before = await f.federation();
  for (const run of [1, 2]) { const popup = await probe(page, run); await popup.close(); }
  expect(await f.federation()).toEqual(before);
  await activate(page);
  const providers = await f.providers();
  expect(providers).toHaveLength(1);
  const first = await applicationLogin(browser, f, providers[0].alias);
  const second = await applicationLogin(browser, f, providers[0].alias);
  expect(second).toBe(first);
  expect(await f.federation()).toHaveLength(before.length + 1);
});

for (const dualRole of [false, true]) {
test(`POST-only SAML metadata sends both native sign-in requests with HTTP POST (${dualRole ? 'SP transient before IdP persistent' : 'IdP only'})`, async ({ page, f }) => {
  await openLink(page, await f.issue('saml'));
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  const metadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${f.saml.entityId}">
    ${dualRole ? `<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><NameIDFormat>${transient}</NameIDFormat></SPSSODescriptor>` : ''}
    <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>
        <X509Certificate>${f.saml.signingCertificates[0]}</X509Certificate>
      </X509Data></KeyInfo></KeyDescriptor>
      <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${f.saml.singleSignOnServiceUrl}"/>
      <NameIDFormat>${persistent}</NameIDFormat>
      <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${f.saml.singleSignOnServiceUrl}"/>
    </IDPSSODescriptor>
  </EntityDescriptor>`;
  await page.getByTestId('metadata-source-document').click();
  await page.locator('textarea#metadata-xml').fill(metadata);
  await page.getByTestId('next').click();
  await expect(page.getByRole('heading', { name: 'Map claims' })).toBeVisible();
  const responsePromise = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  const response = await responsePromise;
  expect(response.status()).toBe(200);
  const draft = await response.json();
  await f.pin('saml', draft.redirectUri);
  const before = await f.federation();
  const requests = [];
  page.context().on('request', request => {
    if (request.url() === f.saml.singleSignOnServiceUrl && request.method() === 'POST' &&
      new URLSearchParams(request.postData() || '').has('SAMLRequest')) requests.push(request);
  });
  for (const run of [1, 2]) {
    const popup = await probe(page, run);
    await popup.close();
  }
  expect(requests).toHaveLength(2);
  expect(await f.federation()).toEqual(before);
  await activate(page);
  const live = (await f.providers()).find(p => !p.config['kc.setup.link.id']);
  expect(live.config.postBindingAuthnRequest).toBe('true');
  expect(live.config.postBindingLogout).toBe('true');
});
}

for (const binding of ['HTTP-Redirect', 'HTTP-POST']) {
test(`imported ${binding} SAML draft supports UI KEEP, required-mapper correction and logout preservation after reload`, async ({ page, f }) => {
  const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201, data: {
    name: 'Correctable imported SAML', policy: {
      schemaVersion: 1, allowedProtocols: ['saml'], allowedProviderIds: ['generic-saml'],
      allowedOidcAuthMethods: ['client_secret_post'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
      requireTwoSuccessfulTests: true, allowDraftCorrections: true,
      mappings: [{ id: 'email', label: 'Email', target: 'email', required: true, sourceEditable: true,
        defaultSourceByProtocol: { saml: { kind: 'SAML_ATTRIBUTE_NAME', name: 'missing-email' } } }],
      branding: { name: 'Fixture SAML', logoAssetId: null, accent: '#006D77' },
      completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
      domains: { verificationRequired: false, routingPublicationAllowed: false },
    },
  } });
  const link = await f.issue('saml', { profileId: profile.id, profileRevision: profile.revision });
  await openLink(page, link);
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await page.getByTestId('metadata-source-document').click();
  await page.locator('textarea#metadata-xml').fill(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${f.saml.entityId}">
    <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>
        <X509Certificate>${f.saml.signingCertificates[0]}</X509Certificate>
      </X509Data></KeyInfo></KeyDescriptor>
      ${binding === 'HTTP-POST' ? `<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${f.saml.singleSignOnServiceUrl}"/>` : ''}
      <NameIDFormat>${persistent}</NameIDFormat>
      <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:${binding}" Location="${f.saml.singleSignOnServiceUrl}"/>
    </IDPSSODescriptor>
  </EntityDescriptor>`);
  await page.getByTestId('advanced-settings').click();
  await page.getByTestId('slo-url').fill(f.saml.singleSignOnServiceUrl);
  await page.getByTestId('next').click();
  const createdResponse = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  const created = await createdResponse;
  expect(created.status()).toBe(200);
  const submitted = created.request().postDataJSON().saml;
  expect(submitted.singleLogoutServiceUrl).toBe(f.saml.singleSignOnServiceUrl);
  expect(submitted.metadataXml.includes('<SingleLogoutService')).toBe(binding === 'HTTP-POST');
  await f.pin('saml', (await created.json()).redirectUri);
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  const nativeBefore = (await f.providers()).find(provider => provider.config['kc.setup.link.id'] === link.id);
  expect(nativeBefore.config.singleLogoutServiceUrl).toBe(f.saml.singleSignOnServiceUrl);
  expect(nativeBefore.config.postBindingAuthnRequest).toBe(String(binding === 'HTTP-POST'));
  expect(nativeBefore.config.postBindingLogout).toBe(String(binding === 'HTTP-POST'));
  const beforeUsers = await f.federation();

  async function correctInUi(source) {
    await page.getByRole('button', { name: 'Edit draft settings' }).click();
    await expect(page.getByLabel('Replace the existing credential')).not.toBeChecked();
    await expect(page.getByTestId('entity-id')).toHaveValue(f.saml.entityId);
    await expect(page.getByTestId('sso-url')).toHaveValue(f.saml.singleSignOnServiceUrl);
    await page.getByTestId('next').click();
    if (source) await page.getByRole('textbox', { name: 'Email source', exact: true }).fill(source);
    const correctedResponse = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'PUT');
    await page.getByTestId('next').click();
    const corrected = await correctedResponse;
    expect(corrected.status()).toBe(200);
    const submitted = corrected.request().postDataJSON();
    expect(submitted.credentialAction).toBe('KEEP');
    expect(submitted.draft.saml).toMatchObject({ entityId: f.saml.entityId,
      singleSignOnServiceUrl: f.saml.singleSignOnServiceUrl, singleLogoutServiceUrl: f.saml.singleSignOnServiceUrl });
    expect(submitted.draft.saml).not.toHaveProperty('metadataXml');
    expect(submitted.draft.saml).not.toHaveProperty('signingCertificates');
    const view = (await sessionRequest(page, f, '/draft'));
    expect(view.status).toBe(200);
    expect(view.body.configuration.singleLogoutServiceUrl).toBe(f.saml.singleSignOnServiceUrl);
    const native = (await f.providers()).find(provider => provider.internalId === nativeBefore.internalId);
    expect(native.config).toEqual(nativeBefore.config);
    return view.body;
  }

  // Exercise the immediate metadata -> Edit -> KEEP path before any page reload.
  const unchanged = await correctInUi();
  expect(unchanged.mappers).toMatchObject([{ userAttribute: 'email', attributeName: 'missing-email' }]);
  const failedProbe = await probe(page, 1);
  await failedProbe.close();
  expect((await sessionRequest(page, f, '/probe-result')).body.requiredClaimsPassed).toBe(false);
  await expect(page.getByTestId('activate')).toBeDisabled();

  // Reload must retain the imported logout URL when a required source is corrected with KEEP.
  await page.reload();
  await expect(page.getByRole('button', { name: 'Edit draft settings' })).toBeVisible();
  const corrected = await correctInUi('email');
  expect(corrected.mappers).toMatchObject([{ userAttribute: 'email', attributeName: 'email' }]);
  const nativeMappers = await f.call(`/admin/realms/${f.realm}/identity-provider/instances/${nativeBefore.alias}/mappers`);
  expect(nativeMappers.find(mapper => mapper.name === 'email').config).toMatchObject({ 'attribute.name': 'email', 'user.attribute': 'email' });
  for (const run of [1, 2]) {
    const popup = await probe(page, run);
    await popup.close();
  }
  const proof = (await sessionRequest(page, f, '/probe-result')).body;
  expect(proof.verdict).toBe('STABLE_CONFIRMED');
  expect(proof.requiredClaimsPassed).toBe(true);
  expect(await f.federation()).toEqual(beforeUsers);
  await activate(page);
  const live = (await f.providers()).find(provider => provider.internalId === nativeBefore.internalId);
  expect(live.config.singleLogoutServiceUrl).toBe(f.saml.singleSignOnServiceUrl);
  expect(live.config.postBindingAuthnRequest).toBe(String(binding === 'HTTP-POST'));
  expect(live.config.postBindingLogout).toBe(String(binding === 'HTTP-POST'));
  expect(live.config.signingCertificate).toBe(nativeBefore.config.signingCertificate);
});
}
