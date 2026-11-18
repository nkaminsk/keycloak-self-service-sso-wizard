import { test, expect } from '../support/fixtures.js';
import { activate, applicationLogin, openLink, probe, sessionRequest, wizardDraft } from '../support/ui.js';
import { fileURLToPath } from 'node:url';
import { seedNativeTarget } from '../support/scoped-flows.js';

for (const provider of ['oidc', 'saml']) test(`${provider} custom selection and Back preserve saved connection settings until explicitly cancelled`, async ({ page, f }, testInfo) => {
  await openLink(page, await f.issue(provider, { allowedProviderTypes: ['oidc', 'saml'] }));
  const choices = page.getByRole('group', { name: 'Connection type', exact: true });
  await expect(choices.getByRole('button')).toHaveCount(2);
  await page.getByRole('button', { name: `Custom ${provider.toUpperCase()}`, exact: true }).click();
  if (provider === 'oidc' && testInfo.project.name === 'chromium')
    await page.screenshot({ path: testInfo.outputPath('connection-type-choices.jpg'), fullPage: true, type: 'jpeg', quality: 90 });
  await wizardDraft(page, f, provider);
  const before = await f.providers();
  await page.getByTestId('back').click();
  await expect(page.getByRole('heading', { name: 'Map claims', exact: true })).toBeVisible();
  await page.getByTestId('back').click();
  await expect(page.getByRole('heading', { name: 'Configure connection', exact: true })).toBeVisible();
  if (provider === 'oidc') {
    await expect(page.getByTestId('client-secret')).toBeVisible();
    await expect(page.getByTestId('client-secret')).toBeDisabled();
    await expect(page.getByTestId('client-secret')).toHaveAttribute('placeholder', 'Saved secret is kept');
    if (testInfo.project.name === 'chromium')
      await page.screenshot({ path: testInfo.outputPath('saved-oidc-configuration.jpg'), fullPage: true, type: 'jpeg', quality: 90 });
    await page.getByLabel('Replace saved client secret').check();
    await page.getByTestId('client-secret').fill('unsaved-replacement-secret');
  }
  await page.getByTestId('back').click();
  await expect(page.getByRole('heading', { name: 'Create application', exact: true })).toBeVisible();
  await page.getByTestId('back').click();
  await expect(page.getByRole('heading', { name: 'Choose connection type', exact: true })).toBeVisible();
  const selected = page.getByRole('button', { name: `Custom ${provider.toUpperCase()}`, exact: true });
  await expect(selected).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('button', { name: `Custom ${provider === 'oidc' ? 'SAML' : 'OIDC'}`, exact: true })).toBeDisabled();
  await selected.click();
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  if (provider === 'oidc') await expect(page.getByTestId('client-secret')).toHaveValue('unsaved-replacement-secret');
  await page.getByRole('button', { name: 'Cancel editing', exact: true }).click();
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  expect(await f.providers()).toEqual(before);
  await page.getByRole('button', { name: 'Edit draft settings', exact: true }).click();
  if (provider === 'oidc') {
    await expect(page.getByTestId('client-secret')).toBeDisabled();
    await expect(page.getByTestId('client-secret')).toBeEmpty();
  }
});

test('realm-approved fields do not restrict unchanged mappers during generic credential rotation', async ({ page, f }) => {
  const target = await seedNativeTarget(f, 'oidc');
  const mappers = `/admin/realms/${f.realm}/identity-provider/instances/${target.alias}/mappers`;
  const email = (await f.call(mappers)).find(mapper => mapper.name === 'email');
  await f.call(`${mappers}/${email.id}`, { method: 'PUT', status: 204,
    data: { ...email, config: { ...email.config, claim: 'given_name', 'user.attribute': 'fixtureProfile' } } });
  const before = await f.call(mappers);
  const link = await f.call(f.links, { method: 'POST', status: 201,
    data: { purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId, requireTwoSuccessfulTests: true } });
  await openLink(page, link);
  await wizardDraft(page, f, 'oidc', { rotation: true });
  await probe(page, 1); await probe(page, 2);
  await expect(page.getByTestId('activate')).toBeEnabled();
  await activate(page);
  expect(await f.call(mappers)).toEqual(before);
});

test('submitted OIDC secrets stay out of later replacement edits', async ({ page, f }) => {
  await openLink(page, await f.issue('oidc'));
  await wizardDraft(page, f, 'oidc');
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await page.getByLabel('Replace saved client secret').check();
  await expect(page.getByTestId('client-secret')).toBeEmpty();
  await page.getByTestId('next').click();
  await expect(page.locator('#client-secret-error')).toBeVisible();
  await page.getByTestId('client-secret').fill('replacement-secret-0123456789abcdef');
  await page.getByTestId('next').click();
  const response = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'PUT');
  await page.getByTestId('next').click();
  expect((await response).status()).toBe(200);
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await page.getByLabel('Replace saved client secret').check();
  await expect(page.getByTestId('client-secret')).toBeEmpty();
});

for (const provider of ['oidc', 'saml']) test(`${provider} realm-approved fields outside profile defaults can be added, removed and tested`, async ({ page, browser, f }, testInfo) => {
  const employeeSource = provider === 'oidc' ? 'https://claims.example/workforce/employee_id' : 'urn:fixture:employee';
  // The upstream Keycloak protocol mapper also uses dotted paths to construct its token JSON.
  const nativeEmployeeClaim = 'https://claims\\.example/workforce/employee_id';
  const userProfilePath = `/admin/realms/${f.realm}/users/profile`;
  const userProfile = await f.call(userProfilePath);
  userProfile.attributes.push({ name: 'employeeId', displayName: 'Employee ID', permissions: { view: ['admin', 'user'], edit: ['admin'] } });
  await f.call(userProfilePath, { method: 'PUT', data: userProfile });
  await f.call(`${f.links}/profiles/settings/mapping-fields`, { method: 'PUT', status: 204,
    data: { approvedMappingFields: ['fixtureProfile', 'employeeId'] } });
  if (provider === 'oidc') await f.call(`/admin/realms/${f.idpRealm}/clients/${f.oidcClient.id}/protocol-mappers/models`, {
    method: 'POST', status: 201, data: { name: 'Employee ID', protocol: 'openid-connect', protocolMapper: 'oidc-usermodel-attribute-mapper',
      config: { 'user.attribute': 'employeeId', 'claim.name': nativeEmployeeClaim, 'jsonType.label': 'String',
        'id.token.claim': 'true', 'access.token.claim': 'false', 'userinfo.token.claim': 'false' } },
  });
  const policy = {
    schemaVersion: 1, allowedProtocols: [provider], allowedProviderIds: [`generic-${provider}`],
    allowedOidcAuthMethods: ['client_secret_post'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
    requireTwoSuccessfulTests: true, allowDraftCorrections: true,
    mappings: [
      { id: 'email', label: 'Email', target: 'email', required: true, sourceEditable: false,
        defaultSourceByProtocol: { [provider]: { kind: provider === 'oidc' ? 'OIDC_CLAIM' : 'SAML_ATTRIBUTE_NAME', name: 'email' } } },
      ...['firstName', 'lastName'].map(target => ({ id: target, label: target === 'firstName' ? 'First name' : 'Last name', target,
        required: true, sourceEditable: false, defaultSourceByProtocol: { [provider]: {
          kind: provider === 'oidc' ? 'OIDC_CLAIM' : 'SAML_ATTRIBUTE_NAME', name: provider === 'oidc' ? target === 'firstName' ? 'given_name' : 'family_name' : target,
        } } })),
    ],
    branding: { name: 'Customer SSO setup', logoAssetId: null, accent: '#006D77' },
    completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
    domains: { verificationRequired: false, routingPublicationAllowed: false },
  };
  const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201, data: { name: 'Custom user fields', policy } });
  await openLink(page, await f.issue(provider, { profileId: profile.id, profileRevision: profile.revision }));
  await f.call(`${f.links}/profiles/settings/mapping-fields`, { method: 'PUT', status: 204,
    data: { approvedMappingFields: ['fixtureProfile'] } });
  const requiredPolicy = { ...policy, mappings: [...policy.mappings, { id: 'employee', label: 'Employee ID', target: 'employeeId', required: true, sourceEditable: true,
    defaultSourceByProtocol: { [provider]: { kind: provider === 'oidc' ? 'OIDC_CLAIM' : 'SAML_ATTRIBUTE_NAME', name: 'employeeId' } } }] };
  const requiredProfile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201, data: { name: 'Required unavailable field', policy: requiredPolicy } });
  expect(await f.call(f.links, { method: 'POST', status: 400, data: { allowedProviderTypes: [provider],
    profileId: requiredProfile.id, profileRevision: requiredProfile.revision, organizationId: f.org.id } }))
    .toMatchObject({ error: 'required_mapping_unavailable' });
  const later = await browser.newContext();
  try {
    const laterPage = await later.newPage();
    await openLink(laterPage, await f.issue(provider, { profileId: profile.id, profileRevision: profile.revision }));
    const before = await f.providers();
    const forbidden = await sessionRequest(laterPage, f, '/draft', { providerType: provider,
      mappers: [...policy.mappings.map(rule => ({ attributeName: rule.defaultSourceByProtocol[provider].name, userAttribute: rule.target })),
        { attributeName: 'employeeId', userAttribute: 'employeeId' }] });
    expect(forbidden.status).toBe(400);
    expect(await f.providers()).toEqual(before);
  } finally { await later.close(); }
  await wizardDraft(page, f, provider);
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await page.getByTestId('next').click();
  await expect(page.getByRole('textbox', { name: 'employeeId source', exact: true })).toHaveCount(0);
  await page.getByRole('combobox', { name: 'Approved Keycloak user field' }).selectOption('employeeId');
  await page.getByRole('button', { name: 'Add mapping', exact: true }).click();
  await page.getByRole('textbox', { name: 'employeeId source', exact: true }).fill(employeeSource);
  await page.getByTestId('next').click();
  const [draft] = await f.providers();
  expect(draft, 'the administrator can inspect the saved native connection').toBeTruthy();
  await probe(page);
  await probe(page, 2);
  await expect(page.getByTestId('activate')).toBeEnabled();
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await page.getByTestId('next').click();
  await expect(page.getByRole('heading', { name: 'Map claims' })).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'employeeId source', exact: true })).toHaveValue(employeeSource);
  await expect(page.getByRole('button', { name: 'Remove Email mapping' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Remove employeeId mapping' }).click();
  await expect(page.getByRole('textbox', { name: 'employeeId source', exact: true })).toHaveCount(0);
  const saved = page.waitForResponse(response => response.url().endsWith('/session/draft') && response.request().method() === 'PUT');
  await page.getByTestId('next').click();
  expect((await saved).status()).toBe(200);
  await expect(page.getByTestId('probe-1-result')).toHaveCount(0);
  const blocked = await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true });
  expect(blocked.status).toBe(409);
  const mapperPath = `/admin/realms/${f.realm}/identity-provider/instances/${draft.alias}/mappers`;
  expect((await f.call(mapperPath)).map(mapper => mapper.config['user.attribute']).sort()).toEqual(['email', 'firstName', 'lastName']);
  await page.getByRole('button', { name: 'Edit draft settings' }).click();
  await page.getByTestId('next').click();
  await page.getByRole('combobox', { name: 'Approved Keycloak user field' }).selectOption('employeeId');
  await page.getByRole('button', { name: 'Add mapping', exact: true }).click();
  const source = page.getByRole('textbox', { name: 'employeeId source', exact: true });
  await expect(source).toBeFocused();
  await expect(source).toHaveValue('employeeId');
  await source.fill(employeeSource);
  const mapping = page.getByRole('region', { name: 'employeeId mapping', exact: true });
  await expect(mapping.getByRole('status', { name: 'Keycloak user field', exact: true })).toHaveText('employeeId');
  await expect(mapping.getByRole('textbox')).toHaveCount(1);
  await expect(page.getByRole('button', { name: 'Add mapping', exact: true })).toBeDisabled();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.setViewportSize({ width: 1265, height: 1000 });
  if (process.env.IDP_CAPTURE_MAPPING_GUIDE === '1' && testInfo.project.name === 'chromium') {
    await page.locator('body').click({ position: { x: 2, y: 2 } });
    await page.screenshot({ path: fileURLToPath(new URL(`../../admin-ui/src/guide-images/${provider}-mappings.jpg`, import.meta.url)), fullPage: true, type: 'jpeg', quality: 88 });
  }
  const readded = page.waitForResponse(response => response.url().endsWith('/session/draft') && response.request().method() === 'PUT');
  await page.getByTestId('next').click();
  expect((await readded).status()).toBe(200);
  const customMapper = (await f.call(mapperPath)).find(mapper => mapper.config['user.attribute'] === 'employeeId');
  expect(customMapper.config[provider === 'oidc' ? 'claim' : 'attribute.name']).toBe(provider === 'oidc' ? nativeEmployeeClaim : employeeSource);
  await probe(page, 1);
  await probe(page, 2);
  if (provider === 'oidc') {
    const proof = (await sessionRequest(page, f, '/probe-result')).body;
    expect(proof.details.map(result => result.run)).toEqual([1, 2]);
    for (const result of proof.details) {
      const tokenClaims = result.sources.find(source => source.label === 'ID token claims');
      expect(tokenClaims.claims).toContainEqual(expect.objectContaining({ name: employeeSource, valueJson: '"employee-001"' }));
    }
  }
  await activate(page);
  await applicationLogin(browser, f, draft.alias);
  const user = (await f.users()).find(user => user.email === 'person@acme.example');
  expect(user.attributes.employeeId).toEqual(['employee-001']);
});

test('frozen profile branding, authentication and mappings work at desktop and mobile widths', async ({ page, f }) => {
  const imageResponse = await fetch(`${f.base}${f.links}/brand-assets`, { method: 'POST',
    headers: { Authorization: `Bearer ${f.token}`, 'Content-Type': 'image/png' },
    body: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAKAAAAAoCAIAAAD2TmbPAAAAeElEQVR4nO3RAQkAIBDAQLV/5zeFCOMuwWB7ZhZd53cAbxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ3CcwXEGxxkcZ/Bqu6fKA020SpGiAAAAAElFTkSuQmCC', 'base64') });
  expect(imageResponse.status).toBe(201);
  const logo = await imageResponse.json();
  const policy = {
    schemaVersion: 1, allowedProtocols: ['oidc'], allowedProviderIds: ['generic-oidc'],
    allowedOidcAuthMethods: ['client_secret_basic'], defaultTtlSeconds: 3600, maxTtlSeconds: 3600,
    requireTwoSuccessfulTests: true, allowDraftCorrections: true,
    mappings: [{ id: 'employee', label: 'Employee ID', target: 'fixtureProfile', required: true,
      sourceEditable: false, defaultSourceByProtocol: { oidc: { kind: 'OIDC_CLAIM', name: 'given_name' } } }],
    branding: { name: 'Fixture enterprise', logoAssetId: logo.id, accent: '#006D77', headerColor: '#fffefa', welcomeHeading: 'Connect to Fixture enterprise', welcomeText: 'Configure your organization’s single sign-on.' },
    completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
    domains: { verificationRequired: false, routingPublicationAllowed: false },
  };
  const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
    data: { name: 'Enterprise wizard', policy } });
  await openLink(page, await f.issue('oidc', { profileId: profile.id, profileRevision: profile.revision }));
  await expect(page.locator('.sso-brand-name')).toHaveText('Fixture enterprise');
  await expect(page.locator('.sso-footer')).toContainText('Powered by SSO Setup Links');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Connect to Fixture enterprise');
  await expect(page.getByText('Configure your organization’s single sign-on.', { exact: true })).toBeVisible();
  await expect(page.getByTestId('next')).toHaveCSS('background-color', 'rgb(0, 109, 119)');
  await expect(page.getByTestId('next')).toHaveCSS('color', 'rgb(255, 255, 255)');
  await expect(page.locator('.sso-brand-image')).toHaveCSS('object-fit', 'contain');
  await expect(page.locator('.sso-brand-image')).toHaveCSS('width', '160px');
  await expect(page.locator('.sso-brand-image')).toHaveCSS('height', '40px');
  await expect(page.locator('.sso-logo-surface')).toHaveCount(0);
  await expect(page.locator('.sso-brand-image')).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
  await expect(page.locator('.sso-header')).toHaveCSS('background-color', 'rgb(255, 254, 250)');
  for (const selector of ['.sso-brand-name', '.sso-brand-caption', '.sso-header-context', '.sso-header-context strong']) {
    await expect(page.locator(selector)).toHaveCSS('color', 'rgb(0, 0, 0)');
  }
  const updatedProfile = await f.call(`${f.links}/profiles/${profile.id}`, { method: 'PUT', data: {
    name: profile.name, enabled: true, expectedVersion: profile.version,
    policy: { ...policy, branding: { ...policy.branding, welcomeHeading: 'Changed later', welcomeText: 'Changed later', accent: '#ffffff', headerColor: '#15191f' } },
  } });
  await page.reload();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Connect to Fixture enterprise');
  await expect(page.getByText('Configure your organization’s single sign-on.', { exact: true })).toBeVisible();
  await expect(page.locator('.sso-header')).toHaveCSS('background-color', 'rgb(255, 254, 250)');
  await expect(page.getByTestId('next')).toHaveCSS('background-color', 'rgb(0, 109, 119)');
  const newInvitationPage = await page.context().newPage();
  try {
    await openLink(newInvitationPage, await f.issue('oidc', { profileId: profile.id, profileRevision: updatedProfile.revision }));
    await expect(newInvitationPage.locator('.sso-header')).toHaveCSS('background-color', 'rgb(21, 25, 31)');
    await expect(newInvitationPage.locator('.sso-header-context strong')).toHaveCSS('color', 'rgb(255, 255, 255)');
    await expect(newInvitationPage.getByTestId('next')).toHaveCSS('background-color', 'rgb(255, 255, 255)');
    await expect(newInvitationPage.getByTestId('next')).toHaveCSS('color', 'rgb(0, 0, 0)');
  } finally { await newInvitationPage.close(); }
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await page.getByTestId('metadata-mode-manual').click();
  await page.getByTestId('advanced-settings').click();
  await expect(page.getByTestId('client-auth-method')).toHaveValue('client_secret_basic');
  await expect(page.getByTestId('client-auth-method').locator('option')).toHaveCount(1);
  await expect(page.getByTestId('client-id')).toHaveAttribute('required', '');
  await expect(page.getByTestId('client-secret')).toHaveAttribute('required', '');
  await expect(page.getByTestId('userinfo-url')).not.toHaveAttribute('required', '');
  for (const [id, key] of Object.entries({ 'authorization-url': 'authorizationUrl', 'token-url': 'tokenUrl',
    'userinfo-url': 'userInfoUrl', 'jwks-url': 'jwksUrl', issuer: 'issuer', 'client-id': 'clientId' })) {
    await page.getByTestId(id).fill(f.oidc[key]);
  }
  await page.getByTestId('client-secret').fill(f.oidc.clientSecret);
  await page.getByTestId('next').click();
  await expect(page.getByRole('heading', { name: 'Map claims' })).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'Employee ID source' })).toBeDisabled();
  await expect(page.getByRole('textbox', { name: 'Employee ID source' })).toHaveValue('given_name');
  await expect(page.getByRole('textbox', { name: 'Employee ID source' })).toHaveAttribute('required', '');
  await expect(page.getByRole('button', { name: 'Remove Employee ID mapping' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Add mapping' })).toBeDisabled();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('heading', { name: 'Map claims' })).toBeVisible();
  await expect(page.locator('.sso-footer')).toContainText('Powered by SSO Setup Links');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
