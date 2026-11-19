import { test, expect, password } from '../support/fixtures.js';
import { adminPassword } from '../support/stack.js';
import { login, selectWorkspaceRealm, openLink, wizardDraft, probe, activate, sessionRequest } from '../support/ui.js';

const instanceProfiles = '/admin/realms/master/idp-setup-links/workspace/profiles';
const masterProfiles = '/admin/realms/master/idp-setup-links/profiles';
const linksIn = realm => `/admin/realms/${realm}/idp-setup-links`;
const writableSettings = value => ({ completionOrigins: value.completionOrigins,
  defaultProfileId: value.defaultProfileId, defaultProfileRevision: value.defaultProfileRevision,
  supportUrl: value.supportUrl ?? null, returnUrl: value.returnUrl ?? null });

async function saveSettings(f, path, current, changes = {}) {
  return f.call(`${path}/settings`, { method: 'PUT', status: 204,
    data: { ...writableSettings(current), ...changes } });
}

// Reuse the fixture's strict, published native policy. Only remove its realm-specific target
// when a policy must be usable in the second realm, whose native user profile lacks that field.
async function policyFixture(f, { customTarget = false } = {}) {
  const profile = await f.mappingProfile();
  const policy = structuredClone(profile.policy);
  if (!customTarget) policy.mappings = policy.mappings.filter(rule => rule.target !== 'fixtureProfile');
  return { policy, privateProfile: profile };
}

async function sharedProfile(f, policy, name = `Shared ${f.realm}`) {
  return f.call(instanceProfiles, { method: 'POST', status: 201, data: { name, policy } });
}

async function updateShared(f, profile, changes = {}) {
  return f.call(`${instanceProfiles}/${profile.id}`, { method: 'PUT', data: {
    expectedVersion: profile.version, name: profile.name, enabled: profile.enabled,
    policy: profile.policy, ...changes,
  } });
}

async function issueIn(f, realm, changes = {}, token = f.token) {
  return f.call(linksIn(realm), { method: 'POST', status: 201, token, data: {
    ...(realm === f.realm ? { organizationId: f.org.id } : {}),
    allowedProviderTypes: ['oidc'], expirationSeconds: 3600, ...changes,
  } });
}

async function masterHome(page, f) {
  await page.goto(`${f.base}/realms/master/idp-setup/admin`);
  await login(page, 'admin', adminPassword);
  await expect(page.getByRole('button', { name: 'Previous links page', exact: true })).toBeVisible();
}

async function realmOwner(f) {
  const user = await f.user(f.realm, 'realm-owner', 'realm-owner@acme.example');
  const client = (await f.call(`/admin/realms/${f.realm}/clients?clientId=realm-management`))[0];
  const role = await f.call(`/admin/realms/${f.realm}/clients/${client.id}/roles/realm-admin`);
  await f.call(`/admin/realms/${f.realm}/users/${user.id}/role-mappings/clients/${client.id}`, {
    method: 'POST', status: 204, data: [role],
  });
  return f.loginToken(f.realm, 'realm-owner', password);
}

async function upload(f, path, bytes, { token = f.token, status = 201 } = {}) {
  const response = await fetch(f.base + path, { method: 'POST', signal: AbortSignal.timeout(15_000),
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/octet-stream' }, body: bytes });
  if (response.status !== status) {
    console.error(`Unexpected branding response: ${response.status} ${await response.clone().text()}`);
    const logs = await f.stack.compose('logs', '--tail', '150', 'keycloak');
    console.error(logs.stdout);
  }
  expect(response.status, `POST ${path}`).toBe(status);
  return response.json();
}

async function publicAsset(f, realm, id, status) {
  const response = await fetch(`${f.base}/realms/${realm}/idp-setup/brand-assets/${id}`, {
    signal: AbortSignal.timeout(15_000),
  });
  expect(response.status, `public branding in ${realm}`).toBe(status);
  if (status === 200) {
    expect(response.headers.get('content-type')).toMatch(/^image\/png/);
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect([...new Uint8Array(await response.arrayBuffer()).slice(0, 8)]).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
  }
}

test('master creates one instance profile/default in the UI; both realms reuse it and issued snapshots stay frozen', async ({ page, browser, f }, testInfo) => {
  const original = await f.call(`${instanceProfiles}/settings`);
  const contexts = [];
  let shared;
  try {
    await masterHome(page, f);
    await page.getByRole('button', { name: 'Profiles', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Instance profiles', exact: true })).toBeVisible();
    await expect(page.getByRole('radio', { name: 'Instance profiles', exact: true })).toBeChecked();
    await expect(page.getByRole('combobox', { name: 'Realm', exact: true })).toHaveCount(0);
    await page.getByRole('button', { name: 'New profile', exact: true }).click();
    const editor = page.getByRole('dialog', { name: 'New profile', exact: true });
    const name = `Instance ${f.realm}`;
    const brand = 'Example app';
    await editor.getByRole('textbox', { name: 'Profile name', exact: true }).fill(name);
    await editor.getByRole('textbox', { name: 'Brand name', exact: true }).fill(brand);
    await expect(editor.getByLabel('Accent and button color', { exact: true })).toHaveValue('#006d77');
    await expect(editor.getByLabel('Header color', { exact: true })).toHaveValue('#26292c');
    await editor.getByRole('textbox', { name: 'Welcome heading (optional)', exact: true }).fill('Connect to Example app');
    await editor.getByRole('textbox', { name: 'Welcome message (optional)', exact: true }).fill('Configure your organization’s single sign-on.');
    await editor.getByRole('checkbox', { name: 'Require two successful sign-in tests', exact: true }).check();
    if (testInfo.project.name === 'chromium') {
      await editor.getByRole('group', { name: /^Setup page branding/ }).scrollIntoViewIfNeeded();
      await page.screenshot({ path: testInfo.outputPath('setup-page-branding.jpg'), fullPage: true, type: 'jpeg', quality: 90 });
    }
    const creation = page.waitForResponse(response => response.url().endsWith(instanceProfiles)
      && response.request().method() === 'POST');
    await editor.getByRole('button', { name: 'Save profile', exact: true }).click();
    const created = await creation;
    expect(created.status()).toBe(201);
    shared = await created.json();
    expect(shared).toMatchObject({ scope: 'INSTANCE', name, revision: 1,
      policy: { requireTwoSuccessfulTests: true, branding: { name: brand, welcomeHeading: 'Connect to Example app', welcomeText: 'Configure your organization’s single sign-on.' } } });
    await expect(editor).toHaveCount(0);

    await page.getByRole('button', { name: 'Settings', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Instance settings', exact: true })).toBeVisible();
    await page.getByRole('combobox', { name: 'Instance default profile', exact: true }).selectOption(shared.id);
    const saving = page.waitForResponse(response => response.url().endsWith(`${instanceProfiles}/settings`)
      && response.request().method() === 'PUT');
    await page.getByRole('button', { name: 'Save instance settings', exact: true }).click();
    const saved = await saving;
    expect(saved.status()).toBe(204);
    expect(Object.keys(saved.request().postDataJSON()).sort()).toEqual(
      ['completionOrigins', 'defaultProfileId', 'defaultProfileRevision', 'returnUrl', 'supportUrl']);
    expect(saved.request().postDataJSON()).toMatchObject({ defaultProfileId: shared.id, defaultProfileRevision: 1 });

    const oldLinks = [];
    for (const realm of [f.realm, f.idpRealm]) {
      const settings = await f.call(`${linksIn(realm)}/profiles/settings`);
      expect(settings).toMatchObject({ defaultProfileId: null, inheritedDefaultProfileId: shared.id,
        inheritedDefaultProfileRevision: 1, inheritedDefaultProfileName: name });
      const catalogue = await f.call(`${linksIn(realm)}/profiles`);
      expect(catalogue.filter(profile => profile.id === shared.id)).toEqual([
        expect.objectContaining({ id: shared.id, name, scope: 'INSTANCE', revision: 1 }),
      ]);
      const link = await issueIn(f, realm);
      expect(link).toMatchObject({ profileId: shared.id, profileRevision: 1, requireTwoSuccessfulTests: true });
      const context = await browser.newContext(); contexts.push(context);
      const recipient = await context.newPage();
      await openLink(recipient, link);
      oldLinks.push({ realm, recipient, wizard: `${f.base}/realms/${realm}/idp-setup` });
      await expect(recipient.locator('.sso-brand-name')).toHaveText(brand);
    }

    // A shared row is visible but read-only when the master selects a destination realm.
    await page.getByRole('button', { name: 'Profiles', exact: true }).click();
    await selectWorkspaceRealm(page, f.realm);
    const table = page.getByRole('table', { name: 'Saved setup profiles', exact: true });
    const sharedRow = table.getByRole('row').filter({ hasText: name });
    await expect(sharedRow).toContainText('Instance profile');
    await sharedRow.getByRole('button', { name: `View ${name}`, exact: true }).click();
    const readOnly = page.getByRole('dialog', { name: `View ${name}`, exact: true });
    await expect(readOnly.getByRole('textbox', { name: 'Profile name', exact: true })).toBeDisabled();
    await expect(readOnly.getByRole('button', { name: 'Save profile', exact: true })).toHaveCount(0);
    await readOnly.getByText('Close', { exact: true }).click();

    const local = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201, data: {
      name: `Local ${f.realm}`, policy: { ...shared.policy, branding: { ...shared.policy.branding, name: 'Realm rules' } },
    } });
    const realmSettings = await f.call(`${f.links}/profiles/settings`);
    await saveSettings(f, `${f.links}/profiles`, realmSettings,
      { defaultProfileId: local.id, defaultProfileRevision: local.revision });
    expect(await issueIn(f, f.realm)).toMatchObject({ profileId: local.id, profileRevision: 1 });
    expect(await issueIn(f, f.realm, { profileId: shared.id, profileRevision: 1 })).toMatchObject({ profileId: shared.id, profileRevision: 1 });
    expect(await issueIn(f, f.idpRealm)).toMatchObject({ profileId: shared.id, profileRevision: 1 });

    // A shared realm default follows the shared shell, while existing invitations retain revision one.
    await saveSettings(f, `${f.links}/profiles`, realmSettings,
      { defaultProfileId: shared.id, defaultProfileRevision: 1 });
    const nextPolicy = structuredClone(shared.policy);
    nextPolicy.branding.name = 'Updated shared setup';
    nextPolicy.allowedOidcAuthMethods = ['client_secret_basic'];
    nextPolicy.allowDraftCorrections = false;
    const firstVersion = shared.version;
    shared = await updateShared(f, shared, { policy: nextPolicy });
    expect(shared.revision).toBe(2);
    for (const realm of [f.realm, f.idpRealm]) {
      expect(await issueIn(f, realm)).toMatchObject({ profileId: shared.id, profileRevision: 2 });
      const preview = await f.call(`${linksIn(realm)}/profiles/preview`, { method: 'POST',
        data: realm === f.realm ? { organizationId: f.org.id } : {} });
      expect(preview).toMatchObject({ profileId: shared.id, profileRevision: 2,
        policy: { branding: { name: 'Updated shared setup' }, allowedOidcAuthMethods: ['client_secret_basic'], allowDraftCorrections: false } });
    }
    for (const old of oldLinks) {
      const snapshot = await sessionRequest(old.recipient, { wizard: old.wizard }, '');
      expect(snapshot.status).toBe(200);
      expect(snapshot.body).toMatchObject({ branding: { name: brand }, allowDraftCorrections: true,
        allowedOidcAuthMethods: ['client_secret_post', 'client_secret_basic'] });
      await old.recipient.reload();
      await expect(old.recipient.locator('.sso-brand-name')).toHaveText(brand);
    }
    await f.call(`${instanceProfiles}/${shared.id}`, { method: 'PUT', status: 412, data: {
      name: shared.name, enabled: true, expectedVersion: firstVersion, policy: shared.policy,
    } });
    await f.call(`${f.links}/profiles/${shared.id}/preview`, { method: 'POST', status: 404,
      data: { organizationId: f.org.id, revision: 1 } });
    shared = await updateShared(f, shared, { enabled: false });
    for (const realm of [f.realm, f.idpRealm]) {
      await f.call(linksIn(realm), { method: 'POST', status: 404,
        data: { ...(realm === f.realm ? { organizationId: f.org.id } : {}), allowedProviderTypes: ['oidc'] } });
    }
    expect(await issueIn(f, f.realm, { profileId: local.id, profileRevision: 1 })).toMatchObject({ profileId: local.id });
    expect((await f.call(`${f.links}/profiles?includeDisabled=true`)).some(profile => profile.id === shared.id)).toBe(false);
  } finally {
    await saveSettings(f, instanceProfiles, original);
    await Promise.all(contexts.map(context => context.close()));
  }
});

test('native issuer and realm owner consume shared rules without gaining instance writes or private master/foreign access', async ({ page, f }) => {
  const original = await f.call(`${instanceProfiles}/settings`);
  try {
    const { policy, privateProfile } = await policyFixture(f);
    const shared = await sharedProfile(f, policy);
    const owner = await realmOwner(f);
    const masterPrivate = await f.call(masterProfiles, { method: 'POST', status: 201,
      data: { name: `Master private ${f.realm}`, policy } });
    const foreign = await f.call(`${linksIn(f.idpRealm)}/profiles`, { method: 'POST', status: 201,
      data: { name: `Foreign private ${f.realm}`, policy } });

    const issuerCatalogue = await f.call(`${f.links}/profiles?organizationId=${f.org.id}`, { token: f.delegatedToken });
    expect(issuerCatalogue).toContainEqual(expect.objectContaining({ id: shared.id, scope: 'INSTANCE' }));
    expect(issuerCatalogue.some(profile => [masterPrivate.id, foreign.id].includes(profile.id))).toBe(false);
    expect(await f.call(`${f.links}/profiles/${shared.id}/preview`, { method: 'POST', token: f.delegatedToken,
      data: { organizationId: f.org.id, revision: 1 } })).toMatchObject({ profileId: shared.id, profileRevision: 1 });
    expect(await issueIn(f, f.realm, { profileId: shared.id, profileRevision: 1 }, f.delegatedToken))
      .toMatchObject({ organizationId: f.org.id, profileId: shared.id });
    await f.call(`${f.links}/profiles/${shared.id}/preview`, { method: 'POST', token: f.delegatedToken, status: 403,
      data: { organizationId: f.other.id } });
    await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403,
      data: { organizationId: f.other.id, profileId: shared.id } });
    await f.call(f.links, { method: 'POST', token: f.delegatedToken, status: 403,
      data: { profileId: shared.id } });
    expect(await f.call(`${f.links}/profiles/${shared.id}`, { token: owner })).toMatchObject({ id: shared.id, scope: 'INSTANCE' });
    expect(await f.call(f.links, { method: 'POST', token: owner, status: 201,
      data: { profileId: shared.id, allowedProviderTypes: ['oidc'] } })).toMatchObject({ profileId: shared.id, organizationIds: [] });

    const png = await page.screenshot({ type: 'png', clip: { x: 0, y: 0, width: 8, height: 6 } });
    for (const token of [owner, f.delegatedToken]) {
      expect(await f.call(`${f.links}/workspace/access`, { token })).toEqual({ instanceAdmin: false });
      for (const global of [instanceProfiles, `${f.links}/workspace/profiles`]) {
        await f.call(global, { token, status: 403 });
        await f.call(`${global}/${shared.id}`, { token, status: 403 });
        await f.call(`${global}/settings`, { token, status: 403 });
        await f.call(global, { token, method: 'POST', status: 403, data: {} });
        await f.call(`${global}/${shared.id}`, { token, method: 'PUT', status: 403, data: {} });
        await f.call(`${global}/settings`, { token, method: 'PUT', status: 403, data: {} });
        await upload(f, `${global}/assets`, png, { token, status: 403 });
      }
    }
    const deniedWrite = { name: 'Denied', policy, expectedVersion: shared.version, enabled: true };
    await f.call(`${f.links}/profiles/${shared.id}`, { token: owner, method: 'PUT', status: 404, data: deniedWrite });
    await f.call(`${f.links}/profiles/${shared.id}`, { token: f.delegatedToken, method: 'PUT', status: 403, data: deniedWrite });
    await f.call(`${f.links}/profiles`, { token: owner, method: 'POST', status: 400,
      data: { name: 'Cannot mark shared', policy, scope: 'INSTANCE' } });
    for (const profile of [masterPrivate, foreign]) {
      await f.call(`${f.links}/profiles/${profile.id}`, { token: owner, status: 404 });
      await f.call(`${f.links}/profiles/${profile.id}/preview`, { token: f.delegatedToken,
        method: 'POST', status: 404, data: { organizationId: f.org.id } });
    }
    await f.call(`${linksIn(f.idpRealm)}/profiles/${privateProfile.id}`, { status: 404 });
    await f.call(`${instanceProfiles}/${masterPrivate.id}`, { status: 404 });
    expect((await f.call(`${instanceProfiles}/${shared.id}`)).revision).toBe(1);

    const sharedAsset = await upload(f, `${instanceProfiles}/assets`, png);
    const privateAsset = await upload(f, '/admin/realms/master/idp-setup-links/brand-assets', png);
    const foreignAsset = await upload(f, `${linksIn(f.idpRealm)}/brand-assets`, png);
    await publicAsset(f, f.realm, sharedAsset.id, 200);
    await publicAsset(f, f.realm, privateAsset.id, 404);
    await publicAsset(f, f.realm, foreignAsset.id, 404);
    await publicAsset(f, 'master', privateAsset.id, 200);

    const custom = await policyFixture(f, { customTarget: true });
    custom.policy.mappings.find(rule => rule.target === 'fixtureProfile').required = true;
    const customShared = await sharedProfile(f, custom.policy, `Custom target ${f.realm}`);
    expect(await f.call(`${f.links}/profiles/${customShared.id}/preview`, { method: 'POST', token: f.delegatedToken,
      data: { organizationId: f.org.id } })).toMatchObject({ profileId: customShared.id });
    const nativeProfilePath = `/admin/realms/${f.idpRealm}/users/profile`;
    expect((await f.call(nativeProfilePath)).attributes.some(attribute => attribute.name === 'fixtureProfile')).toBe(false);
    await f.call(`${linksIn(f.idpRealm)}/profiles/${customShared.id}/preview`, { method: 'POST', status: 400, data: {} });
    await f.call(linksIn(f.idpRealm), { method: 'POST', status: 400,
      data: { profileId: customShared.id, allowedProviderTypes: ['oidc'] } });
    expect((await f.call(nativeProfilePath)).attributes.some(attribute => attribute.name === 'fixtureProfile')).toBe(false);
  } finally {
    await saveSettings(f, instanceProfiles, original);
  }
});

test('shared sanitized logo and approved completion links survive a real OIDC setup and honor current approval removal', async ({ page, f }) => {
  const original = await f.call(`${instanceProfiles}/settings`);
  const realmOriginal = await f.call(`${f.links}/profiles/settings`);
  try {
    const supportOrigin = 'https://support.example';
    const returnOrigin = 'https://app.example';
    await saveSettings(f, instanceProfiles, original,
      { completionOrigins: [...new Set([...original.completionOrigins, supportOrigin, returnOrigin])] });
    const png = await page.screenshot({ type: 'png', clip: { x: 0, y: 0, width: 8, height: 6 } });
    const logo = await upload(f, `${instanceProfiles}/assets`, png);
    const { policy } = await policyFixture(f);
    policy.branding = { name: 'Instance-branded setup', logoAssetId: logo.id, accent: '#006D77' };
    policy.completion = { supportUrl: `${supportOrigin}/sso-help`, returnUrl: `${returnOrigin}/settings/sso` };
    const shared = await sharedProfile(f, policy, `Completed setup ${f.realm}`);
    await saveSettings(f, instanceProfiles, await f.call(`${instanceProfiles}/settings`),
      { defaultProfileId: shared.id, defaultProfileRevision: shared.revision });
    const settings = await f.call(`${f.links}/profiles/settings`);
    expect(settings.completionOrigins).toEqual([]);
    expect(settings.effectiveCompletionOrigins).toEqual(expect.arrayContaining([supportOrigin, returnOrigin]));
    const link = await f.issue('oidc');
    expect(link).toMatchObject({ profileId: shared.id, profileRevision: 1 });
    await openLink(page, link);
    const image = page.locator('.sso-brand img');
    await expect(image).toHaveAttribute('src', new URL(`${f.wizard}/brand-assets/${logo.id}`).pathname);
    await expect(image).toHaveJSProperty('naturalWidth', 8);
    await expect(page.locator('.sso-brand-name')).toHaveText('Instance-branded setup');
    await wizardDraft(page, f);
    await (await probe(page, 1)).close();
    await (await probe(page, 2)).close();
    await activate(page);
    const completed = page.getByRole('navigation', { name: 'After-setup links', exact: true });
    await expect(completed.getByRole('link', { name: 'Get support', exact: true })).toHaveAttribute('href', policy.completion.supportUrl);
    await expect(completed.getByRole('link', { name: 'Return to your application', exact: true })).toHaveAttribute('href', policy.completion.returnUrl);
    expect((await f.providers()).filter(provider => provider.enabled)).toHaveLength(1);

    // Realm approval keeps one applicable website approved after its instance approval is removed.
    await saveSettings(f, `${f.links}/profiles`, realmOriginal, { completionOrigins: [supportOrigin] });
    await saveSettings(f, instanceProfiles, await f.call(`${instanceProfiles}/settings`), {
      completionOrigins: original.completionOrigins.filter(origin => ![supportOrigin, returnOrigin].includes(origin)),
    });
    expect((await sessionRequest(page, f, '')).body.completion).toEqual({ supportUrl: policy.completion.supportUrl, returnUrl: null });
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Your connection is active.', exact: true })).toBeVisible();
    await expect(completed.getByRole('link', { name: 'Get support', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Return to your application', exact: true })).toHaveCount(0);
    await saveSettings(f, `${f.links}/profiles`, realmOriginal, { completionOrigins: [] });
    expect((await sessionRequest(page, f, '')).body.completion).toEqual({ supportUrl: null, returnUrl: null });
    await page.reload();
    await expect(page.getByRole('navigation', { name: 'After-setup links', exact: true })).toHaveCount(0);
    await expect(image).toHaveJSProperty('naturalWidth', 8);
  } finally {
    await saveSettings(f, `${f.links}/profiles`, realmOriginal);
    await saveSettings(f, instanceProfiles, original);
  }
});
