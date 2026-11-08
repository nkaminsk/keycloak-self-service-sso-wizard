import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { test, expect } from '../support/fixtures.js';
import { openLink, sessionRequest, login, applicationLogin } from '../support/ui.js';

async function signingKey(f) {
  const realm = await f.call(`/admin/realms/${f.idpRealm}`);
  const root = `/admin/realms/${f.idpRealm}/components`;
  const name = `maintenance-key-${randomUUID()}`;
  await f.call(root, { method: 'POST', status: 201, data: { name, parentId: realm.id,
    providerId: 'rsa-generated', providerType: 'org.keycloak.keys.KeyProvider',
    config: { priority: ['200'], active: ['true'], enabled: ['true'], algorithm: ['RS256'], keySize: ['2048'] } } });
  const keys = await f.call(`/admin/realms/${f.idpRealm}/keys`);
  const key = keys.keys.find(item => item.kid === keys.active.RS256);
  const component = (await f.call(root)).find(item => item.name === name);
  return { certificate: key.certificate, kid: key.kid, select: async active => {
    await f.call(`${root}/${component.id}`, { method: 'PUT', status: 204,
      data: { ...component, config: { ...component.config, active: [String(active)] } } });
    const current = await f.call(`/admin/realms/${f.idpRealm}/keys`);
    expect(current.active.RS256 === key.kid).toBe(active);
  } };
}

async function signIn(page, url, success) {
  const popup = await page.context().newPage();
  try {
    const callback = popup.waitForResponse(response => response.url().includes('/broker/') &&
      response.url().includes('/endpoint') && response.request().method() === 'POST');
    await popup.goto(url);
    const button = popup.getByRole('button', { name: /sign in/i });
    const complete = popup.getByRole('heading', { name: 'Returning to setup', exact: true });
    if (success) await expect(button.or(complete)).toBeVisible();
    else await expect(button).toBeVisible();
    if (await button.isVisible()) await login(popup, 'fixture-user');
    const response = await callback;
    if (success) await expect(complete).toBeVisible();
    else {
      expect(response.status()).toBeGreaterThanOrEqual(400);
      // The response event precedes the form-POST document commit. Finish the
      // rejected navigation before closing its page, and verify why it failed.
      await expect(popup.getByText('Invalid signature in response from identity provider.', { exact: true })).toBeVisible();
    }
  } finally { await popup.close(); }
}

async function rejectsApplicationLogin(browser, f, alias) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage(); let callbackSeen = false;
    await page.route(`${f.base}/app-callback*`, route => { callbackSeen = true; return route.fulfill({ body: 'Unexpected callback' }); });
    const verifier = randomBytes(32).toString('base64url');
    const params = new URLSearchParams({ client_id: 'fixture-app', response_type: 'code', scope: 'openid',
      redirect_uri: `${f.base}/app-callback`, kc_idp_hint: alias, state: randomUUID(),
      code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' });
    const rejected = page.waitForResponse(response => response.url().includes(`/broker/${alias}/endpoint`) && response.request().method() === 'POST');
    await page.goto(`${f.base}/realms/${f.realm}/protocol/openid-connect/auth?${params}`);
    await login(page, 'fixture-user');
    expect((await rejected).status()).toBeGreaterThanOrEqual(400);
    await expect(page.getByText('Invalid signature in response from identity provider.', { exact: true })).toBeVisible();
    expect(callbackSeen).toBe(false);
  } finally { await context.close(); }
}

for (const operation of ['ADD', 'REPLACE', 'RETIRE']) {
  test(`SAML ${operation} proves new signing key and preserves the existing account`, async ({ browser, page, f }) => {
    test.setTimeout(240_000);
    const key = await signingKey(f);
    const oldCertificate = f.saml.signingCertificates[0];
    expect(key.certificate).not.toBe(oldCertificate);
    await key.select(false);
    const alias = `key-maintenance-${randomUUID().slice(0, 8)}`;
    const native = `/admin/realms/${f.realm}/identity-provider/instances`;
    await f.call(native, { method: 'POST', status: 201, data: { alias, providerId: 'saml', enabled: true,
      config: { idpEntityId: f.saml.entityId, singleSignOnServiceUrl: f.saml.singleSignOnServiceUrl,
        'kc.setup.delegated-updates': 'true', // Native owner opts in this synthetic setup-established target.
        signingCertificate: operation === 'RETIRE' ? `${oldCertificate},${key.certificate}` : oldCertificate,
        validateSignature: 'true', principalType: 'SUBJECT', postBindingAuthnRequest: 'true' } } });
    await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, { method: 'POST', status: 204, data: alias });
    for (const field of ['email', 'firstName', 'lastName']) await f.call(`${native}/${alias}/mappers`, {
      method: 'POST', status: 201, data: { name: field, identityProviderAlias: alias,
        identityProviderMapper: 'saml-user-attribute-idp-mapper',
        config: { 'attribute.name': field, 'user.attribute': field, syncMode: 'IMPORT' } },
    });
    const liveCallback = `${f.base}/realms/${f.realm}/broker/${alias}/endpoint`;
    await f.pin('saml', liveCallback);
    const userId = await applicationLogin(browser, f, alias);
    const federation = await f.federation();
    const original = await f.call(`${native}/${alias}`);
    const mappers = await f.call(`${native}/${alias}/mappers`);
    const policy = { schemaVersion: 1, allowedProtocols: ['saml'], allowedProviderIds: ['generic-saml'],
      allowedOidcAuthMethods: ['client_secret_post'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
      requireTwoSuccessfulTests: true, allowDraftCorrections: true, mappings: [],
      branding: { name: 'Key maintenance', logoAssetId: null, accent: '#006D77' }, completion: { supportUrl: null, returnUrl: null },
      maintenanceCapabilities: [`CERTIFICATE_${operation}`], domains: { verificationRequired: false, routingPublicationAllowed: false }, };
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201, data: { name: operation, policy } });
    const link = await f.call(f.links, { method: 'POST', status: 201, token: f.delegatedToken, data: {
      purpose: 'MAINTAIN', targetIdentityProviderId: original.internalId, profileId: profile.id, profileRevision: profile.revision,
      expirationSeconds: 3600, requireTwoSuccessfulTests: true } });
    await openLink(page, link);
    const draft = await sessionRequest(page, f, '/draft', { providerType: 'saml', maintenance: {
      certificateOperation: operation, signingCertificates: [key.certificate] } });
    expect(draft.status).toBe(200);
    await f.pin('saml', draft.body.redirectUri);
    const oldAttempt = await sessionRequest(page, f, '/test', {});
    await signIn(page, oldAttempt.body.testUrl, false);
    expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
    expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
    expect(await f.federation()).toEqual(federation);
    await key.select(true);
    const pair = await sessionRequest(page, f, '/test', {});
    expect(pair.status).toBe(200);
    await signIn(page, pair.body.testUrl, true);
    await signIn(page, pair.body.testReauthUrl, true);
    expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
    expect(await f.federation()).toEqual(federation);
    expect((await sessionRequest(page, f, '/activate', { hideOnLogin: false, acceptUntestedRisk: false })).status).toBe(200);
    const updated = await f.call(`${native}/${alias}`);
    expect(updated.internalId).toBe(original.internalId);
    expect(updated.alias).toBe(original.alias);
    expect(updated.config.signingCertificate.split(',').sort()).toEqual(
      (operation === 'ADD' ? [oldCertificate, key.certificate] : [key.certificate]).sort());
    expect(await f.call(`${native}/${alias}/mappers`)).toEqual(mappers);
    await f.pin('saml', liveCallback);
    expect(await applicationLogin(browser, f, alias)).toBe(userId);
    await key.select(false);
    if (operation === 'ADD') expect(await applicationLogin(browser, f, alias)).toBe(userId);
    else await rejectsApplicationLogin(browser, f, alias);
    expect(await f.federation()).toEqual(federation);
  });
}
