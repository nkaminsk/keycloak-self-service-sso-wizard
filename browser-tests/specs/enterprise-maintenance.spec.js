import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { test as productTest, expect } from '../support/fixtures.js';
import { openLink, probe, sessionRequest, login } from '../support/ui.js';

const exec = promisify(execFile);
const test = productTest.extend({
  maintenanceReceiver: [async ({ stack }, use) => {
    const { stdout } = await stack.compose('ps', '-q', 'keycloak');
    const name = `${stack.project}-maintenance-receiver`;
    const source = fileURLToPath(new URL('../support/maintenance-receiver.mjs', import.meta.url));
    await exec('docker', ['run', '-d', '--rm', '--name', name, '--network', `container:${stdout.trim()}`,
      '--mount', `type=bind,source=${source},target=/fixture/receiver.mjs,readonly`,
      'node:22-alpine', 'node', '/fixture/receiver.mjs']);
    const request = async (path, body) => {
      const script = `const r=await fetch('http://127.0.0.1:8097${path}',${JSON.stringify(body === undefined ? {} : {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      })});if(!r.ok)throw Error('Receiver control failed');process.stdout.write(await r.text());`;
      const result = await exec('docker', ['exec', name, 'node', '--input-type=module', '-e', script]);
      return result.stdout ? JSON.parse(result.stdout) : undefined;
    };
    try {
      await expect.poll(async () => request('/stats').then(() => true).catch(() => false)).toBe(true);
      await use({ origin: 'http://127.0.0.1:8097', stats: () => request('/stats'),
        reset: () => request('/reset', {}), configure: upstream => request('/configure', { upstream }) });
    } finally { await exec('docker', ['rm', '-f', name]); }
  }, { scope: 'worker' }],
});

const policy = (provider, capabilities, method = 'client_secret_post') => ({
  schemaVersion: 1, allowedProtocols: [provider], allowedProviderIds: [`generic-${provider}`],
  allowedOidcAuthMethods: [method], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
  requireTwoSuccessfulTests: true, allowDraftCorrections: true,
  mappings: [{ id: 'email', label: 'Email', target: 'email', required: false, sourceEditable: true,
    defaultSourceByProtocol: { [provider]: { kind: provider === 'oidc' ? 'OIDC_CLAIM' : 'SAML_ATTRIBUTE_NAME', name: 'email' } } }],
  branding: { name: 'Maintenance', logoAssetId: null, accent: '#006D77' },
  completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: capabilities,
  domains: { verificationRequired: false, routingPublicationAllowed: false },
});

async function targetAndLink(f, provider, capabilities, config) {
  const alias = `maintenance-${randomUUID().slice(0, 8)}`;
  const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
    data: { name: `Maintenance ${provider}`, policy: policy(provider, capabilities, config.clientAuthMethod) } });
  await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201,
    // The owner explicitly opts this synthetic setup-established target into delegated updates.
    data: { alias, providerId: provider, enabled: true, displayName: 'Existing connection',
      config: { ...config, 'kc.setup.delegated-updates': 'true' } } });
  await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, {
    method: 'POST', status: 204, data: alias });
  const target = await f.call(`/admin/realms/${f.realm}/identity-provider/instances/${alias}`);
  const link = await f.call(f.links, { method: 'POST', status: 201, token: f.delegatedToken,
    data: { purpose: 'MAINTAIN', targetIdentityProviderId: target.internalId,
      profileId: profile.id, profileRevision: profile.revision, expirationSeconds: 3600,
      requireTwoSuccessfulTests: true } });
  return { alias, link };
}

const providerPath = (f, alias) => `/admin/realms/${f.realm}/identity-provider/instances/${alias}`;
const oidcConfig = (f, method = 'client_secret_post') => ({
  ...f.oidc, clientAuthMethod: method, validateSignature: 'true', useJwksUrl: 'true',
  ...(method.endsWith('_jwt') ? { clientAssertionAudience: f.oidc.issuer,
    clientAssertionSigningAlg: 'HS256' } : {}),
  clientSecret: method === 'client_secret_jwt' ? '0123456789abcdef0123456789abcdef' : f.oidc.clientSecret,
});

async function nativeSignIn(page, url) {
  const popup = await page.context().newPage();
  try {
    await popup.goto(url);
    await login(popup, 'fixture-user');
    await expect(popup.getByRole('heading', { name: 'Returning to setup', exact: true })).toBeVisible();
  } finally { await popup.close(); }
}

async function maintenanceAudit(stack, linkId) {
  if (!/^[A-Za-z0-9-]{1,36}$/.test(linkId)) throw new Error('Unexpected disposable link identifier');
  const { stdout } = await stack.compose('exec', '-T', 'postgres', 'psql', '-U', 'keycloak', '-d', 'keycloak', '-Atc',
    `SELECT EVENT_TYPE FROM IDP_SETUP_AUDIT_EVENT WHERE SETUP_LINK_ID='${linkId}' ORDER BY CREATED_AT,EVENT_TYPE`);
  return stdout.trim().split(/\r?\n/);
}

for (const method of ['client_secret_post', 'client_secret_basic', 'client_secret_jwt']) {
  test(`ENDPOINTS-only maintenance cannot send inherited ${method} to another token origin`, async ({ page, f, maintenanceReceiver }) => {
    const { alias, link } = await targetAndLink(f, 'oidc', ['ENDPOINTS'], oidcConfig(f, method));
    const original = await f.call(providerPath(f, alias));
    await openLink(page, link);
    await maintenanceReceiver.reset();
    const result = await sessionRequest(page, f, '/draft', { providerType: 'oidc', maintenance: {
      endpoints: { tokenUrl: `${maintenanceReceiver.origin}/capture/token` },
    } });
    const observed = await maintenanceReceiver.stats();
    const context = await sessionRequest(page, f, '');
    expect.soft(result.status, 'cross-origin token endpoint must be rejected before draft creation').toBe(400);
    expect.soft(result.body.error).toBe('maintenance_endpoint_origin_changed');
    expect.soft(Boolean(result.body.testUrl || result.body.testReauthUrl || result.body.redirectUri)).toBe(false);
    expect.soft(observed, 'a rejected draft must send no native credential request').toMatchObject({
      requests: 0,
    });
    expect.soft(context.body).toMatchObject({ status: 'ACTIVE', draftCreated: false });
    expect.soft(await f.providers()).toHaveLength(1);
    expect(JSON.stringify(await f.call(providerPath(f, alias))) === JSON.stringify(original), 'live provider stays unchanged').toBe(true);
    console.log(`Maintenance token canary ${method}: ${JSON.stringify(observed)}`);
  });
}

test('ENDPOINTS-only maintenance rejects another userinfo origin before creating a draft', async ({ page, f, maintenanceReceiver }) => {
  const { alias, link } = await targetAndLink(f, 'oidc', ['ENDPOINTS'], oidcConfig(f));
  const original = await f.call(providerPath(f, alias));
  await openLink(page, link);
  await maintenanceReceiver.reset();
  const result = await sessionRequest(page, f, '/draft', { providerType: 'oidc', maintenance: {
    endpoints: { userInfoUrl: `${maintenanceReceiver.origin}/capture/userinfo` },
  } });
  const observed = await maintenanceReceiver.stats();
  expect.soft(result.status).toBe(400);
  expect.soft(result.body.error).toBe('maintenance_endpoint_origin_changed');
  expect.soft(Boolean(result.body.testUrl || result.body.testReauthUrl || result.body.redirectUri)).toBe(false);
  expect.soft(observed, 'a rejected endpoint must receive no upstream bearer token').toMatchObject({ requests: 0 });
  expect.soft(await f.providers()).toHaveLength(1);
  expect(JSON.stringify(await f.call(providerPath(f, alias))) === JSON.stringify(original), 'live provider stays unchanged').toBe(true);
  console.log(`Maintenance userinfo canary: ${JSON.stringify(observed)}`);
});

for (const credentialAction of ['KEEP', 'REPLACE']) {
  test(`maintenance correction ${credentialAction} rejects a new token origin without changing revision or native proof`, async ({ page, f, maintenanceReceiver }) => {
    const { alias, link } = await targetAndLink(f, 'oidc', ['ENDPOINTS', 'CREDENTIAL_ROTATION'], oidcConfig(f));
    const original = await f.call(providerPath(f, alias));
    await openLink(page, link);
    const created = await sessionRequest(page, f, '/draft', { providerType: 'oidc', maintenance: {
      endpoints: { tokenUrl: `${f.oidc.tokenUrl}?maintenance=original` },
    } });
    expect(created.status).toBe(200);
    await f.pin('oidc', created.body.redirectUri);
    const started = await sessionRequest(page, f, '/test', {});
    expect(started.status).toBe(200);
    await nativeSignIn(page, started.body.testUrl);
    const proof = await sessionRequest(page, f, '/probe-result');
    expect(proof.body.verdict).toBe('STABLE_LIKELY');
    const before = await sessionRequest(page, f, '/draft');
    await maintenanceReceiver.reset();
    const result = await sessionRequest(page, f, '/draft', { expectedDraftRevision: before.body.draftRevision,
      credentialAction, draft: { providerType: 'oidc', maintenance: {
        endpoints: { tokenUrl: `${maintenanceReceiver.origin}/capture/correction` },
        ...(credentialAction === 'REPLACE' ? { clientSecret: 'replacement-fixture-secret' } : {}),
      } } }, { method: 'PUT' });
    const observed = await maintenanceReceiver.stats();
    expect.soft(result.status).toBe(400);
    expect.soft(result.body.error).toBe('maintenance_endpoint_origin_changed');
    expect.soft(observed).toMatchObject({ requests: 0 });
    const after = await sessionRequest(page, f, '/draft');
    expect.soft(after.body).toEqual(before.body);
    expect.soft((await sessionRequest(page, f, '/probe-result')).body).toEqual(proof.body);
    expect.soft(await f.providers()).toHaveLength(2);
    expect(JSON.stringify(await f.call(providerPath(f, alias))) === JSON.stringify(original), 'live provider stays unchanged').toBe(true);
    console.log(`Maintenance correction ${credentialAction} canary: ${JSON.stringify(observed)}`);
  });
}

test('same-origin endpoint paths and queries preserve split-origin OIDC and pass two native sign-ins', async ({ page, f, maintenanceReceiver }) => {
  await maintenanceReceiver.configure(f.oidc.tokenUrl.replace(/\/token$/, ''));
  await maintenanceReceiver.reset();
  const config = { ...oidcConfig(f), tokenUrl: `${maintenanceReceiver.origin}/proxy/current/token`,
    userInfoUrl: `${maintenanceReceiver.origin}/proxy/current/userinfo` };
  const { alias, link } = await targetAndLink(f, 'oidc', ['ENDPOINTS'], config);
  const original = await f.call(providerPath(f, alias));
  expect(new URL(config.authorizationUrl).origin).not.toBe(new URL(config.tokenUrl).origin);
  await openLink(page, link);
  const selected = { authorizationUrl: `${f.oidc.authorizationUrl}?maintenance=same-origin`,
    tokenUrl: `${maintenanceReceiver.origin}/proxy/discard/../next/token?maintenance=same-origin`,
    userInfoUrl: `${maintenanceReceiver.origin}/proxy/next/userinfo?maintenance=same-origin` };
  const created = await sessionRequest(page, f, '/draft', { providerType: 'oidc', maintenance: { endpoints: selected } });
  expect(created.status).toBe(200);
  await f.pin('oidc', created.body.redirectUri);
  await page.reload();
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  await probe(page, 1);
  await probe(page, 2);
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
  const activated = await sessionRequest(page, f, '/activate', { acceptUntestedRisk: false });
  expect(activated.status).toBe(200);
  const after = await f.call(providerPath(f, alias));
  expect(after.internalId).toBe(original.internalId);
  expect(after.config.authorizationUrl).toBe(selected.authorizationUrl);
  expect(after.config.tokenUrl).toBe(`${maintenanceReceiver.origin}/proxy/next/token?maintenance=same-origin`);
  expect(after.config.userInfoUrl).toBe(selected.userInfoUrl);
  expect(after.config.clientId === original.config.clientId && after.config.clientSecret === original.config.clientSecret).toBe(true);
  expect(await maintenanceReceiver.stats()).toMatchObject({ requests: 0, proxyTokenRequests: 2, proxyUserInfoRequests: 2 });
  expect(await f.providers()).toHaveLength(1);
});

test('maintenance submits only selected OIDC fields and keeps secret redacted through correction', async ({ page, f }) => {
  const { link } = await targetAndLink(f, 'oidc', ['ENDPOINTS', 'DISPLAY_NAME', 'CREDENTIAL_ROTATION'], {
    ...f.oidc,
    clientId: 'fixed-client', clientSecret: 'old-secret', clientAuthMethod: 'client_secret_post',
    validateSignature: 'true', useJwksUrl: 'true',
  });
  await openLink(page, link);
  await expect(page.getByRole('heading', { name: 'Update single sign-on' })).toBeVisible();
  await page.getByTestId('next').click();
  await expect(page.getByText('Current connection: READY')).toBeVisible();
  await page.getByTestId('maintenance-display-name-select').check();
  await page.getByTestId('maintenance-display-name').fill('Updated connection');
  await page.getByTestId('maintenance-authorizationUrl-select').check();
  await page.getByTestId('maintenance-authorizationUrl').fill(`${f.oidc.authorizationUrl}?maintenance=1`);
  await page.getByTestId('maintenance-secret-select').check();
  await page.getByTestId('maintenance-client-secret').fill('new-client-secret');
  const request = page.waitForRequest(r => r.url().endsWith('/session/draft') && r.method() === 'POST');
  const response = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  expect((await request).postDataJSON()).toEqual({ providerType: 'oidc', maintenance: {
    displayName: 'Updated connection', endpoints: { authorizationUrl: `${f.oidc.authorizationUrl}?maintenance=1` }, clientSecret: 'new-client-secret',
  } });
  expect((await response).status()).toBe(200);
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await expect(page.getByTestId('maintenance-client-secret')).toBeEmpty();
  await expect(page.getByTestId('maintenance-authorizationUrl')).toBeEmpty();
  const saved = await sessionRequest(page, f, '/draft');
  expect(saved.body.maintenance.keepEndpoints).toEqual(['authorizationUrl']);
  expect(JSON.stringify(saved.body)).not.toContain('maintenance=1');
  const correction = page.waitForRequest(r => r.url().endsWith('/session/draft') && r.method() === 'PUT');
  await page.getByTestId('next').click();
  expect((await correction).postDataJSON()).toEqual({ expectedDraftRevision: 1, credentialAction: 'KEEP', draft: {
    providerType: 'oidc', maintenance: { displayName: 'Updated connection', keepEndpoints: ['authorizationUrl'] },
  } });
  await expect(page.getByRole('heading', { name: 'Test the connection updates' })).toBeVisible();
  const inspection = await sessionRequest(page, f, '/target-inspection');
  expect(inspection.body.credentialPresent.clientSecret).toBe(true);
  expect(JSON.stringify(inspection.body)).not.toContain('old-secret');
});

test('SAML certificate ADD keeps selected new trust on reload without exposing old DER in inspection', async ({ page, f }) => {
  const newCertificate = readFileSync(new URL('../../src/test/resources/certificates/maintenance-new.pem', import.meta.url), 'utf8');
  const { link } = await targetAndLink(f, 'saml', ['CERTIFICATE_ADD', 'CERTIFICATE_REPLACE', 'CERTIFICATE_RETIRE'], {
    idpEntityId: f.saml.entityId, singleSignOnServiceUrl: f.saml.singleSignOnServiceUrl,
    signingCertificate: f.saml.signingCertificates[0], validateSignature: 'true', principalType: 'SUBJECT', postBindingAuthnRequest: 'true',
  });
  await openLink(page, link);
  await page.getByTestId('next').click();
  const currentTrust = page.getByRole('region', { name: 'Signing certificates', exact: true });
  await expect(currentTrust).toBeVisible();
  await expect(currentTrust.getByRole('listitem')).toHaveCount(1);
  await expect(currentTrust).not.toContainText(f.saml.signingCertificates[0]);
  await page.getByTestId('maintenance-certificate-operation').selectOption('ADD');
  await page.getByTestId('maintenance-certificates').fill(newCertificate);
  const response = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  expect((await response).status()).toBe(200);
  const inspection = await sessionRequest(page, f, '/target-inspection');
  expect(inspection.body.certificates).toHaveLength(1);
  expect(JSON.stringify(inspection.body)).not.toContain(f.saml.signingCertificates[0]);
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Test the connection updates' })).toBeVisible();
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await expect(page.getByTestId('maintenance-certificate-operation')).toHaveValue('ADD');
  await expect(page.getByTestId('maintenance-certificates')).toHaveValue(/MIIC/);
});

test('two native sign-ins apply selected maintenance to the same organization target', async ({ page, f, stack }) => {
  const { alias, link } = await targetAndLink(f, 'oidc', ['DISPLAY_NAME'], {
    ...f.oidc, clientAuthMethod: 'client_secret_post', validateSignature: 'true', useJwksUrl: 'true',
  });
  const original = await f.call(`/admin/realms/${f.realm}/identity-provider/instances/${alias}`);
  await openLink(page, link);
  const registration = await sessionRequest(page, f, '/registration/oidc');
  expect(registration.status).toBe(200);
  expect(registration.body).toMatchObject({ providerType: 'oidc', temporaryTestCallback: true });
  expect(registration.body.redirectUri).not.toBe(`${f.base}/realms/${f.realm}/broker/${alias}/endpoint`);
  expect(await f.call(`/admin/realms/${f.realm}/identity-provider/instances/${alias}`)).toEqual(original);
  await page.getByTestId('next').click();
  await page.getByTestId('maintenance-display-name-select').check();
  await page.getByTestId('maintenance-display-name').fill('Maintained connection');
  const draftResponse = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  const draft = await (await draftResponse).json();
  expect(draft.redirectUri).toBe(registration.body.redirectUri);
  await f.pin('oidc', draft.redirectUri);
  await probe(page, 1);
  await probe(page, 2);
  await expect(page.getByText('Both required sign-in tests passed')).toBeVisible();
  const activation = page.waitForRequest(r => r.url().endsWith('/session/activate') && r.method() === 'POST');
  const activated = page.waitForResponse(r => r.url().endsWith('/session/activate') && r.request().method() === 'POST');
  await page.getByTestId('activate').click();
  expect((await activation).postDataJSON()).toEqual({ acceptUntestedRisk: false });
  expect((await activated).status()).toBe(200);
  await expect(page.getByRole('heading', { name: 'Your connection is updated.' })).toBeVisible();
  const after = await f.call(`/admin/realms/${f.realm}/identity-provider/instances/${alias}`);
  expect(after.internalId).toBe(original.internalId);
  expect(after.displayName).toBe('Maintained connection');
  expect(after.config.clientId).toBe(original.config.clientId);
  expect(after.config.clientSecret).toBe(original.config.clientSecret);
  const events = await maintenanceAudit(stack, link.id);
  expect(events).toContain('MAINTENANCE_COMPLETED');
  expect(events).not.toContain('CREDENTIALS_ROTATED');
});


test('native private-key JWT connections require owner migration before maintenance or rotation', { tag: '@server' }, async ({ f }) => {
  const alias = `unsupported-signer-${randomUUID().slice(0, 8)}`;
  await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201,
    data: { alias, providerId: 'oidc', enabled: true, config: { ...f.oidc, clientSecret: undefined,
      clientAuthMethod: 'private_key_jwt', clientAssertionSigningAlg: 'RS256', clientAssertionAudience: f.oidc.tokenUrl } } });
  const target = await f.call(providerPath(f, alias));
  for (const purpose of ['MAINTAIN', 'ROTATE_CREDENTIALS']) await f.call(f.links, { method: 'POST', status: 400,
    data: { purpose, targetIdentityProviderId: target.internalId } });
  expect(await f.call(providerPath(f, alias))).toEqual(target);
});
