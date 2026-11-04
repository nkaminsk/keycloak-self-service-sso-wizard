import { test, expect, persistent } from '../support/fixtures.js';
import { openLink, probe, activate, sessionRequest, applicationLogin } from '../support/ui.js';

const policy = {
  schemaVersion: 1, allowedProtocols: ['saml'], allowedProviderIds: ['generic-saml'],
  allowedOidcAuthMethods: ['client_secret_post'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
  requireTwoSuccessfulTests: true, allowDraftCorrections: true,
  mappings: ['email', 'firstName', 'lastName'].map(target => ({
    id: target, label: target, target, required: false, sourceEditable: true,
    defaultSourceByProtocol: { saml: { kind: 'SAML_ATTRIBUTE_NAME', name: target } },
  })),
  branding: { name: 'Signed SSO fixture', logoAssetId: null, accent: '#006D77' },
  completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
  domains: { verificationRequired: false, routingPublicationAllowed: false },
};

for (const binding of ['HTTP-Redirect', 'HTTP-POST']) {
  test(`signed ${binding} requests use displayed SP keys through recovery, tests, activation and account reuse`, async ({ page, browser, f }) => {
    await f.honorSamlResponseBinding();
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
      data: { name: 'Signed SAML', policy } });
    await openLink(page, await f.issue('saml', { profileId: profile.id, profileRevision: profile.revision }));
    await page.getByTestId('next').click();
    await page.getByTestId('next').click();
    const choice = page.getByRole('checkbox', { name: 'Sign authentication requests', exact: true });
    if (binding === 'HTTP-Redirect') {
      await page.getByTestId('metadata-mode-manual').click();
      await page.getByTestId('advanced-settings').click();
      await page.getByTestId('entity-id').fill(f.saml.entityId);
      await page.getByTestId('sso-url').fill(f.saml.singleSignOnServiceUrl);
      await page.locator('textarea#signing-certificate').fill(f.saml.signingCertificates[0]);
      await choice.check();
    } else {
      await page.getByTestId('metadata-source-document').click();
      await page.getByTestId('advanced-settings').click();
      await page.locator('textarea#metadata-xml').fill(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${f.saml.entityId}">
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="1">
          <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>${f.saml.signingCertificates[0]}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
          <NameIDFormat>${persistent}</NameIDFormat>
          <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${f.saml.singleSignOnServiceUrl}"/>
        </IDPSSODescriptor></EntityDescriptor>`);
      await expect(choice).toBeChecked();
      await expect(choice).toBeDisabled();
    }
    await page.getByTestId('next').click();
    await page.getByTestId('next').click();
    await expect(page.getByTestId('run-probe-1')).toBeVisible();
    const callback = await page.getByTestId('redirect-uri').locator('input').inputValue();
    const metadataUrl = await page.getByTestId('sp-metadata').locator('input').inputValue();
    expect(metadataUrl).toBe(`${callback}/descriptor`);
    const metadataResponse = await page.request.get(metadataUrl);
    expect(metadataResponse.status()).toBe(200);
    const metadata = await metadataResponse.text();
    const declaration = await page.evaluate(xml => {
      const document = new DOMParser().parseFromString(xml, 'application/xml');
      const sp = document.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:metadata', 'SPSSODescriptor')[0];
      return { signed: sp.getAttribute('AuthnRequestsSigned'), certificates: document.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'X509Certificate').length };
    }, metadata);
    expect(declaration.signed).toBe('true');
    expect(declaration.certificates).toBeGreaterThan(0);
    // The native upstream imports exactly the registration document displayed to the recipient.
    const converted = await fetch(`${f.base}/admin/realms/${f.idpRealm}/client-description-converter`, {
      method: 'POST', headers: { Authorization: `Bearer ${f.token}`, 'Content-Type': 'application/xml' }, body: metadata,
    });
    expect(converted.status).toBe(200);
    const imported = await converted.json();
    expect(imported.redirectUris).toContain(callback);
    expect(imported.attributes['saml.client.signature']).toBe('true');
    expect(imported.attributes['saml.signing.certificate']).toBeTruthy();
    const upstreamPath = `/admin/realms/${f.idpRealm}/clients/${f.samlClient.id}`;
    const upstream = await f.call(upstreamPath);
    await f.call(upstreamPath, { method: 'PUT', status: 204, data: { ...upstream,
      redirectUris: imported.redirectUris, attributes: { ...upstream.attributes, ...imported.attributes },
    } });
    if (binding === 'HTTP-POST') {
      const saved = (await sessionRequest(page, f, '/draft')).body;
      const config = saved.configuration;
      const attemptedDowngrade = await sessionRequest(page, f, '/draft', {
        expectedDraftRevision: saved.draftRevision, credentialAction: 'KEEP', draft: {
          providerType: 'saml', displayName: saved.displayName, mappers: saved.mappers,
          saml: { entityId: config.idpEntityId, singleSignOnServiceUrl: config.singleSignOnServiceUrl,
            nameIdPolicyFormat: config.nameIDPolicyFormat, principalType: config.principalType,
            signAuthnRequests: false },
        },
      }, { method: 'PUT' });
      expect(attemptedDowngrade.status).toBe(200);
      expect(attemptedDowngrade.body.configuration.wantAuthnRequestsSigned).toBe('true');
      expect(attemptedDowngrade.body.configuration.authnRequestSigningRequired).toBe('true');
    }
    await page.reload();
    await expect(page.getByRole('button', { name: 'Edit draft settings' })).toBeVisible();
    await page.getByRole('button', { name: 'Edit draft settings' }).click();
    await page.getByTestId('advanced-settings').click();
    await expect(choice).toBeChecked();
    if (binding === 'HTTP-POST') await expect(choice).toBeDisabled();
    await expect(page.getByLabel('Replace the existing credential')).not.toBeChecked();
    await page.getByTestId('next').click();
    const correction = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'PUT');
    await page.getByTestId('next').click();
    expect((await correction).status()).toBe(200);
    const readback = (await sessionRequest(page, f, '/draft')).body;
    expect(readback.configuration.wantAuthnRequestsSigned).toBe('true');
    const requests = [];
    page.context().on('request', request => {
      if (request.url().split('?')[0] !== f.saml.singleSignOnServiceUrl) return;
      const parameters = request.method() === 'POST' ? new URLSearchParams(request.postData() || '') : new URL(request.url()).searchParams;
      if (parameters.has('SAMLRequest')) requests.push({ method: request.method(), parameters: Object.fromEntries(parameters) });
    });
    const before = await f.federation();
    for (const run of [1, 2]) { const popup = await probe(page, run); await popup.close(); }
    expect(requests).toHaveLength(2);
    for (const request of requests) {
      expect(request.method).toBe(binding === 'HTTP-POST' ? 'POST' : 'GET');
      if (request.method === 'GET') {
        expect(request.parameters.SigAlg).toBe('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');
        expect(request.parameters.Signature).toBeTruthy();
      } else {
        const method = await page.evaluate(xml => new DOMParser().parseFromString(xml, 'application/xml')
          .getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'SignatureMethod')[0]?.getAttribute('Algorithm'),
        Buffer.from(request.parameters.SAMLRequest, 'base64').toString('utf8'));
        expect(method).toBe('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');
      }
    }
    expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
    expect(await f.federation()).toEqual(before);
    await activate(page);
    const live = (await f.providers())[0];
    expect(Object.keys(live.config).filter(key => key.startsWith('kc.setup.'))).toEqual(['kc.setup.delegated-updates']);
    expect(live.config['kc.setup.delegated-updates']).toBe('true');
    const first = await applicationLogin(browser, f, live.alias);
    expect(await applicationLogin(browser, f, live.alias)).toBe(first);
    expect(await f.federation()).toHaveLength(before.length + 1);

    // Prove this upstream enforces signatures. A fresh unsigned production request must be rejected.
    const nativePath = `/admin/realms/${f.realm}/identity-provider/instances/${live.alias}`;
    const deniedContext = await browser.newContext();
    try {
      await f.call(nativePath, { method: 'PUT', status: 204, data: { ...live,
        config: { ...live.config, wantAuthnRequestsSigned: 'false' } } });
      const denied = await deniedContext.newPage();
      const rejected = denied.waitForResponse(r => r.url().split('?')[0] === f.saml.singleSignOnServiceUrl && r.status() === 400);
      const parameters = new URLSearchParams({ client_id: 'fixture-app', response_type: 'code', scope: 'openid',
        redirect_uri: `${f.base}/app-callback`, kc_idp_hint: live.alias, state: 'unsigned-fixture' });
      await denied.goto(`${f.base}/realms/${f.realm}/protocol/openid-connect/auth?${parameters}`);
      expect((await rejected).status()).toBe(400);
      expect(await f.federation()).toHaveLength(before.length + 1);
    } finally {
      await f.call(nativePath, { method: 'PUT', status: 204, data: live });
      await deniedContext.close();
    }
  });
}
