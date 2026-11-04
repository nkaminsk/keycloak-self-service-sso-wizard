import { test, expect, persistent } from '../support/fixtures.js';
import { openLink, sessionRequest, login } from '../support/ui.js';
import { inflateRawSync } from 'node:zlib';

const policy = {
  schemaVersion: 1, allowedProtocols: ['saml'], allowedProviderIds: ['generic-saml'],
  allowedOidcAuthMethods: ['client_secret_post'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
  requireTwoSuccessfulTests: true, allowDraftCorrections: true, mappings: [],
  branding: { name: 'Fixture SAML', logoAssetId: null, accent: '#006D77' },
  completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
  domains: { verificationRequired: false, routingPublicationAllowed: false },
};

for (const binding of ['HTTP-POST', 'HTTP-Redirect']) {
test(`SAML ${binding} requests require POST responses through KEEP and literal certificate REPLACE`, async ({ page, f }) => {
  await f.honorSamlResponseBinding();
  const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
    data: { name: 'Correctable SAML', policy } });
  const usersBefore = await f.federation();
  const link = await f.issue('saml', { profileId: profile.id, profileRevision: profile.revision });
  await openLink(page, link);
  const metadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${f.saml.entityId}">
    <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>
        <X509Certificate>${f.saml.signingCertificates[0]}</X509Certificate>
      </X509Data></KeyInfo></KeyDescriptor>
      <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:${binding}" Location="${f.saml.singleSignOnServiceUrl}"/>
      <NameIDFormat>${persistent}</NameIDFormat>
      <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:${binding}" Location="${f.saml.singleSignOnServiceUrl}"/>
    </IDPSSODescriptor>
  </EntityDescriptor>`;
  const created = await sessionRequest(page, f, '/draft', { providerType: 'saml', displayName: 'Before correction',
    saml: { entityId: f.saml.entityId, metadataXml: metadata,
      nameIdPolicyFormat: persistent, principalType: 'SUBJECT' } });
  expect(created.status).toBe(200);
  await f.pin('saml', created.body.redirectUri);
  const nativeBefore = (await f.providers())[0];
  expect(nativeBefore.config.postBindingAuthnRequest).toBe(String(binding === 'HTTP-POST'));
  expect(nativeBefore.config.postBindingLogout).toBe(String(binding === 'HTTP-POST'));
  expect(nativeBefore.config.postBindingResponse).toBe('true');
  const read = await sessionRequest(page, f, '/draft');
  expect(read.status).toBe(200);
  const configuration = read.body.configuration;
  const typed = { entityId: configuration.idpEntityId,
    singleSignOnServiceUrl: configuration.singleSignOnServiceUrl,
    singleLogoutServiceUrl: configuration.singleLogoutServiceUrl,
    nameIdPolicyFormat: configuration.nameIDPolicyFormat,
    principalType: configuration.principalType,
    principalAttribute: configuration.principalAttribute };
  const corrected = { providerType: 'saml', displayName: 'After correction', saml: typed };
  const requests = [];
  const responses = [];
  page.context().on('request', request => {
    const url = new URL(request.url());
    const parameters = request.method() === 'POST'
      ? new URLSearchParams(request.postData() || '') : url.searchParams;
    if (`${url.origin}${url.pathname}` === f.saml.singleSignOnServiceUrl && parameters.has('SAMLRequest')) {
      const encoded = Buffer.from(parameters.get('SAMLRequest'), 'base64');
      const xml = request.method() === 'POST' ? encoded : inflateRawSync(encoded);
      requests.push({ method: request.method(), xml: xml.toString('utf8') });
    }
    if (request.url() === created.body.redirectUri && parameters.has('SAMLResponse')) responses.push(request.method());
  });
  async function verifyProbe() {
    const started = await sessionRequest(page, f, '/test', {});
    expect(started.status).toBe(200);
    const probe = await page.context().newPage();
    try {
      await probe.goto(started.body.testUrl);
      await login(probe, 'fixture-user');
      await expect(probe.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
    } finally { await probe.close(); }
  }
  const kept = await sessionRequest(page, f, '/draft', { expectedDraftRevision: read.body.draftRevision,
    credentialAction: 'KEEP', draft: corrected }, { method: 'PUT' });
  expect(kept.status).toBe(200);
  expect((await f.providers())[0].config.postBindingAuthnRequest).toBe(String(binding === 'HTTP-POST'));
  expect((await f.providers())[0].config.postBindingLogout).toBe(String(binding === 'HTTP-POST'));
  expect((await f.providers())[0].config.postBindingResponse).toBe('true');
  await verifyProbe();
  const replaced = await sessionRequest(page, f, '/draft', { expectedDraftRevision: kept.body.draftRevision,
    credentialAction: 'REPLACE', draft: { ...corrected,
      saml: { ...typed, signingCertificates: f.saml.signingCertificates } } }, { method: 'PUT' });
  expect(replaced.status).toBe(200);
  const nativeAfter = (await f.providers())[0];
  expect(nativeAfter.internalId).toBe(nativeBefore.internalId);
  expect(nativeAfter.config.postBindingAuthnRequest).toBe(String(binding === 'HTTP-POST'));
  expect(nativeAfter.config.postBindingLogout).toBe(String(binding === 'HTTP-POST'));
  expect(nativeAfter.config.postBindingResponse).toBe('true');
  await verifyProbe();
  expect(requests).toHaveLength(2);
  for (const request of requests) {
    expect(request.method).toBe(binding === 'HTTP-POST' ? 'POST' : 'GET');
    const attributes = await page.evaluate(xml => {
      const request = new DOMParser().parseFromString(xml, 'application/xml').documentElement;
      return { responseBinding: request.getAttribute('ProtocolBinding'),
        acs: request.getAttribute('AssertionConsumerServiceURL'), forceAuthn: request.getAttribute('ForceAuthn') };
    }, request.xml);
    expect(attributes).toEqual({ responseBinding: 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
      acs: created.body.redirectUri, forceAuthn: 'true' });
    expect(new URL(attributes.acs).pathname.startsWith(`${f.stack.path}/realms/${f.realm}/broker/`)).toBe(true);
  }
  expect(responses).toEqual(['POST', 'POST']);
  expect(await f.federation()).toEqual(usersBefore);
});
}
