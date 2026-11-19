import { expect } from '@playwright/test';
import { openConnections, openConnectionUpdate, issuerPanel, openLink, wizardDraft, probe, sessionRequest, applicationLogin } from './ui.js';

// Real Keycloak workflows shared by scoped SSO acceptance tests.
export const scopeQuery = f => f.org ? `?organizationId=${encodeURIComponent(f.org.id)}` : '';
const nativePath = f => `/admin/realms/${f.realm}/identity-provider/instances`;
const liveProvider = (f, alias) => f.call(`${nativePath(f)}/${encodeURIComponent(alias)}`);

export function maintenancePolicy(provider) {
  return { schemaVersion: 1, allowedProtocols: [provider], allowedProviderIds: [`generic-${provider}`],
    allowedOidcAuthMethods: ['client_secret_post', 'client_secret_basic'], defaultTtlSeconds: 604800, maxTtlSeconds: 2592000,
    requireTwoSuccessfulTests: true, allowDraftCorrections: true, mappings: [],
    branding: { name: 'Tested connection maintenance', logoAssetId: null, accent: '#006D77' },
    completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: ['DISPLAY_NAME'],
    domains: { verificationRequired: false, routingPublicationAllowed: false } };
}

export async function seedNativeTarget(f, provider, alias = `native-${provider}`, { delegatedUpdates = false } = {}) {
  const config = provider === 'oidc'
    ? { ...f.oidc, clientAuthMethod: 'client_secret_post', validateSignature: 'true', useJwksUrl: 'true' }
    : { idpEntityId: f.saml.entityId, singleSignOnServiceUrl: f.saml.singleSignOnServiceUrl,
      signingCertificate: f.saml.signingCertificates[0], validateSignature: 'true', principalType: 'SUBJECT', postBindingAuthnRequest: 'true' };
  // Only the native owner opts synthetic setup-established targets into delegated maintenance.
  // Ordinary native targets remain unmarked so authorization tests exercise the native boundary.
  if (delegatedUpdates) config['kc.setup.delegated-updates'] = 'true';
  await f.call(nativePath(f), { method: 'POST', status: 201,
    data: { alias, providerId: provider, enabled: true, displayName: `Existing ${provider.toUpperCase()} connection`, config } });
  for (const [attribute, oidcClaim] of [['email', 'email'], ['firstName', 'given_name'], ['lastName', 'family_name']]) {
    await f.call(`${nativePath(f)}/${alias}/mappers`, { method: 'POST', status: 201, data: {
      name: attribute, identityProviderAlias: alias, identityProviderMapper: `${provider}-user-attribute-idp-mapper`,
      config: { 'user.attribute': attribute, syncMode: 'IMPORT', [provider === 'oidc' ? 'claim' : 'attribute.name']: provider === 'oidc' ? oidcClaim : attribute },
    } });
  }
  if (f.org) await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, {
    method: 'POST', status: 204, data: alias });
  await f.pin(provider, `${f.base}/realms/${f.realm}/broker/${alias}/endpoint`);
  return liveProvider(f, alias);
}

export async function issueScopedUi(page, f, provider, { purpose = 'CREATE', target, profile } = {}) {
  let modal;
  if (purpose !== 'CREATE') {
    modal = await openConnectionUpdate(page, f, target);
    if (purpose === 'MAINTAIN') await modal.getByRole('combobox', { name: 'Allowed updates' }).selectOption('MAINTAIN');
  } else {
    await page.getByTestId('create-link').click();
    modal = page.getByRole('dialog', { name: 'Create setup link', exact: true });
    if (f.org) await modal.getByRole('checkbox', { name: f.org.name, exact: true }).check();
    else await modal.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true }).check();
    await modal.getByLabel(provider === 'oidc' ? 'SAML' : 'OIDC', { exact: true }).uncheck();
  }
  await expect(modal.getByText(/SCIM|provisioning/i)).toHaveCount(0);
  if (profile) {
    const response = page.waitForResponse(r => r.url().endsWith(`/profiles/${profile.id}/preview`)
      && r.request().method() === 'POST' && r.request().postDataJSON().purpose === purpose);
    await modal.getByRole('combobox', { name: 'Setup profile' }).selectOption(profile.id);
    const previewResponse = await response;
    expect(previewResponse.status()).toBe(200);
    const rules = await previewResponse.json();
    expect(rules).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
    await expect(modal.getByRole('combobox', { name: 'Setup profile' })).toHaveValue(profile.id);
    await expect(modal.getByRole('heading', {
      name: `Info alert: ${rules.policy.branding.name} \u00b7 revision ${profile.revision}`, exact: true,
    })).toBeVisible();
  }
  const strict = modal.getByLabel('Require two successful sign-in tests', { exact: true });
  if (purpose === 'MAINTAIN') { await expect(strict).toBeChecked(); await expect(strict).toBeDisabled(); }
  else await strict.check();
  const response = page.waitForResponse(r => r.url().endsWith(f.links) && r.request().method() === 'POST');
  await modal.getByRole('button', { name: 'Create', exact: true }).click();
  const issued = await response;
  expect(issued.status()).toBe(201);
  const request = issued.request().postDataJSON();
  if (purpose === 'CREATE') {
    expect(request.organizationId ?? null).toBe(f.org?.id ?? null);
    expect(request).not.toHaveProperty('allowedDomains');
  }
  else { expect(request).not.toHaveProperty('organizationId'); expect(request.targetIdentityProviderId).toBe(target.internalId); }
  if (profile) expect(request).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
  const link = await issued.json();
  if (profile) expect(link).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
  expect(link.requireTwoSuccessfulTests).toBe(true);
  expect(link.organizationId ?? null).toBe(f.org?.id ?? null);
  await expect(page.getByRole('dialog', { name: 'Setup link created', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  return link;
}

async function strictPair(page, f, before, linkId) {
  const completions = async () => (await f.call(`${f.links}/integrations/events?max=100`))
    .filter(event => event.resourceId === linkId && event.category === 'SETUP' && event.status === 'COMPLETED');
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
  await expect(page.getByTestId('activate')).toBeDisabled();
  await (await probe(page, 1)).close();
  expect(await completions()).toHaveLength(0);
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
  await page.reload();
  await expect(page.getByTestId('probe-1-result')).toBeVisible();
  await (await probe(page, 2)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body).toMatchObject({
    run: 2, verdict: 'STABLE_CONFIRMED', subjectStable: true, sameUser: true });
  expect(await completions()).toHaveLength(1);
  const afterProof = await f.federation();
  expect(afterProof).toEqual(before);
  return afterProof;
}

async function applyChanges(page, f, purpose) {
  await expect(page.getByTestId('activate')).toBeEnabled();
  await expect(page.getByRole('heading', { name: /Both required sign-in tests passed/ })).toBeVisible();
  await expect(page.getByTestId('domain-select')).toHaveCount(0);
  await expect(page.getByTestId('hide-when-org-unknown')).toHaveCount(0);
  const response = page.waitForResponse(r => r.url().endsWith('/session/activate') && r.request().method() === 'POST');
  await page.getByTestId('activate').click();
  const activation = await response;
  expect(activation.status()).toBe(200);
  expect(activation.request().postDataJSON()).not.toHaveProperty('domain');
  expect(activation.request().postDataJSON()).not.toHaveProperty('hideWhenOrgUnknown');
  const body = await activation.json();
  expect(body.activated).toBe(true);
  if (purpose === 'CREATE') expect(body.linkedToOrganization).toBe(Boolean(f.org));
  await expect(page.getByRole('heading', { name: purpose === 'CREATE' ? 'Your connection is active.'
    : purpose === 'MAINTAIN' ? 'Your connection is updated.' : 'Your credential is current.', exact: true })).toBeVisible();
  await expect(page.getByText(/SCIM|provisioning/i)).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Domain ownership', exact: true })).toHaveCount(0);
  expect((await sessionRequest(page, f, '')).body.status).toBe('ACTIVATED');
  expect((await sessionRequest(page, f, '/test', {})).status).toBe(409);
  expect((await sessionRequest(page, f, '/draft', { providerType: 'oidc' })).status).toBe(409);
}

async function verifyNativeScope(f, target) {
  const realmTargets = await f.call(`${f.links}/targets`);
  expect(realmTargets.some(item => item.id === target.internalId)).toBe(!f.org);
  if (f.org) {
    const scoped = await f.call(`${f.links}/targets${scopeQuery(f)}`, { token: f.delegatedToken });
    expect(scoped.some(item => item.id === target.internalId)).toBe(true);
    const linked = await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`);
    expect(linked.some(item => item.alias === target.alias)).toBe(true);
  }
}

export async function runCreation({ owner, wizard, browser, f, provider, nativeOwner = !f.org }) {
  await issuerPanel(owner, f, nativeOwner);
  const access = await f.call(`${f.links}/access`);
  expect(access).toMatchObject({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: Boolean(f.org) });
  const link = await issueScopedUi(owner, f, provider);
  await openLink(wizard, link);
  const before = await f.federation();
  const draft = await wizardDraft(wizard, f, provider);
  const pending = (await f.providers())[0];
  expect(pending).toMatchObject({ enabled: true, hideOnLogin: true });
  expect(pending.config['kc.setup.link.id']).toBe(link.id);
  const context = (await sessionRequest(wizard, f, '')).body;
  expect(context.organizationScoped).toBe(Boolean(f.org));
  expect(context).not.toHaveProperty('provisioning');
  const afterProof = await strictPair(wizard, f, before, link.id);
  await applyChanges(wizard, f, 'CREATE');
  const afterActivation = await f.federation();
  expect(afterActivation).toEqual(before);
  const targets = await f.providers();
  expect(targets).toHaveLength(1);
  const target = targets[0];
  expect(target.internalId).toBe(pending.internalId);
  expect(target.config['kc.setup.link.id']).toBeUndefined();
  expect(target.config['kc.setup.delegated-updates']).toBe('true');
  if (provider === 'oidc') expect(target.config['idp.setup.networkGuard']).toBe('true');
  for (const key of ['organizationDomain', 'kc.org.domain', 'kc.org.broker.redirect.mode.email-matches'])
    expect(target.config).not.toHaveProperty(key);
  if (f.org) expect(target.config['kc.org.broker.login.hide-when-org-unknown']).toBe('true');
  else expect(target.config).not.toHaveProperty('kc.org.broker.login.hide-when-org-unknown');
  await verifyNativeScope(f, target);
  const firstUser = await applicationLogin(browser, f, target.alias);
  const afterLogin = await f.federation();
  expect(afterLogin).toHaveLength(before.length + 1);
  expect(await applicationLogin(browser, f, target.alias)).toBe(firstUser);
  expect(await f.federation()).toEqual(afterLogin);
  return { purpose: 'CREATE', provider, organizationScoped: Boolean(f.org), nativeProviderIdPreserved: true,
    userCountBefore: before.length, userCountAfterProof: afterProof.length, userCountAfterActivation: afterActivation.length,
    userCountAfterApplicationLogin: afterLogin.length, repeatedApplicationLoginReusesAccount: true, draftRedirectUri: draft.redirectUri };
}

async function replacementCredential(f, provider) {
  if (provider === 'oidc') {
    const secret = 'new-native-scope-fixture-secret';
    const client = await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}`);
    await f.call(`/admin/realms/${f.idpRealm}/clients/${client.id}`, { method: 'PUT', status: 204, data: { ...client, secret } });
    return { secret };
  }
  const realm = await f.call(`/admin/realms/${f.idpRealm}`);
  await f.call(`/admin/realms/${f.idpRealm}/components`, { method: 'POST', status: 201, data: {
    name: 'Scope fixture replacement signing key', parentId: realm.id, providerId: 'rsa-generated', providerType: 'org.keycloak.keys.KeyProvider',
    config: { priority: ['200'], active: ['true'], enabled: ['true'], algorithm: ['RS256'], keySize: ['2048'] } } });
  const keys = await f.call(`/admin/realms/${f.idpRealm}/keys`);
  const certificate = keys.keys.find(key => key.kid === keys.active.RS256)?.certificate;
  expect(certificate).toBeTruthy();
  expect(certificate).not.toBe(f.saml.signingCertificates[0]);
  return { certificate };
}

export async function runUpdate({ owner, wizard, browser, f, provider, purpose, nativeOwner = !f.org }) {
  const target = await seedNativeTarget(f, provider, `native-${provider}`, { delegatedUpdates: !nativeOwner });
  const account = await applicationLogin(browser, f, target.alias);
  const before = await f.federation();
  const mapperPath = `${nativePath(f)}/${target.alias}/mappers`;
  const mappers = await f.call(mapperPath);
  let profile;
  if (purpose === 'MAINTAIN') profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
    data: { name: `Strict ${provider} maintenance`, policy: maintenancePolicy(provider) } });
  await issuerPanel(owner, f, nativeOwner);
  const link = await issueScopedUi(owner, f, provider, { purpose, target, profile });
  if (await owner.getByRole('button', { name: 'Links', exact: true }).count()) {
    await owner.getByRole('button', { name: 'Links', exact: true }).click();
    const row = owner.getByRole('grid', { name: 'Setup links', exact: true }).getByRole('row').filter({ hasText: target.alias });
    await expect(row).toBeVisible();
    await row.getByRole('button', { name: 'View details', exact: true }).click();
    const detail = owner.getByRole('complementary', { name: 'Setup progress', exact: true });
    await expect(detail).toContainText(link.id);
    await expect(detail).toContainText(target.alias);
    await expect(owner.getByRole('columnheader', { name: 'Connection / scope', exact: true })).toBeVisible();
  } else {
    await expect(owner.getByRole('button', { name: 'Show all setup links', exact: true })).toBeVisible();
    await expect(owner.getByRole('columnheader', { name: 'Connection', exact: true })).toBeVisible();
  }
  const historyScope = f.org ? `organizationId=${encodeURIComponent(f.org.id)}` : 'realmOnly=true';
  const history = await f.call(`${f.links}?${historyScope}&connectionId=${target.internalId}`);
  expect(history.items.some(item => item.id === link.id)).toBe(true);
  expect(history.items.every(item => item.connectionId === target.internalId)).toBe(true);
  await openConnections(owner, f);
  await expect(owner.getByTestId(`update-connection-${target.internalId}`)).toBeVisible();
  await openLink(wizard, link);
  if (purpose === 'MAINTAIN') {
    await wizard.getByTestId('next').click();
    await expect(wizard.getByText('Current connection: READY')).toBeVisible();
    await wizard.getByTestId('maintenance-display-name-select').check();
    await wizard.getByTestId('maintenance-display-name').fill(`Maintained ${provider.toUpperCase()} connection`);
    const response = wizard.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
    await wizard.getByTestId('next').click();
    const created = await response;
    expect(created.status()).toBe(200);
    expect(created.request().postDataJSON()).toEqual({ providerType: provider, maintenance: { displayName: `Maintained ${provider.toUpperCase()} connection` } });
    await f.pin(provider, (await created.json()).redirectUri);
  } else await wizardDraft(wizard, f, provider, { rotation: true, ...await replacementCredential(f, provider) });
  expect(await liveProvider(f, target.alias)).toEqual(target);
  const afterProof = await strictPair(wizard, f, before, link.id);
  expect(await liveProvider(f, target.alias)).toEqual(target);
  await applyChanges(wizard, f, purpose);
  const after = await liveProvider(f, target.alias);
  const strip = value => ({ ...value, ...(purpose === 'MAINTAIN' ? { displayName: null } : {}), config: Object.fromEntries(
    Object.entries(value.config).filter(([key]) => key !== 'idp.setup.networkGuard' && (purpose === 'MAINTAIN' || !['clientSecret', 'signingCertificate', 'validatingX509Certs'].includes(key)))) });
  expect(strip(after)).toEqual(strip(target));
  if (provider === 'oidc') expect(after.config['idp.setup.networkGuard']).toBe('true');
  if (purpose === 'MAINTAIN') expect(after.displayName).toBe(`Maintained ${provider.toUpperCase()} connection`);
  expect(await f.call(mapperPath)).toEqual(mappers);
  expect(await f.providers()).toHaveLength(1);
  const afterActivation = await f.federation();
  expect(afterActivation).toEqual(before);
  await verifyNativeScope(f, after);
  expect(await applicationLogin(browser, f, target.alias)).toBe(account);
  const afterLogin = await f.federation();
  expect(afterLogin).toEqual(before);
  return { purpose, provider, organizationScoped: Boolean(f.org), nativeProviderIdPreserved: after.internalId === target.internalId,
    userCountBefore: before.length, userCountAfterProof: afterProof.length, userCountAfterActivation: afterActivation.length,
    userCountAfterApplicationLogin: afterLogin.length, repeatedApplicationLoginReusesAccount: true, mappersPreserved: true };
}

