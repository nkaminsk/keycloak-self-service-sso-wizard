import { createHash, randomBytes } from 'node:crypto';
import { test, expect } from '../support/fixtures.js';
import { openLink, login, probe, sessionRequest } from '../support/ui.js';
import { maintenancePolicy, seedNativeTarget } from '../support/scoped-flows.js';
import { waitForApplicationCallback } from '../support/native-email.js';

// Unlike applicationLogin(), return the application's actual claims, not just its subject.
// Each call starts with an empty context, completes native authorization-code/PKCE login,
// and exchanges the real code. The callback intercept supplies only a landing page.
async function applicationClaims(browser, f, alias, username) {
  const context = await browser.newContext();
  try {
    expect(await context.cookies()).toEqual([]);
    const page = await context.newPage();
    await page.route(`${f.base}/app-callback*`, route => route.fulfill({
      contentType: 'text/html', body: '<h1>Application callback</h1>',
    }));
    const verifier = randomBytes(32).toString('base64url');
    const state = randomBytes(16).toString('hex');
    const params = new URLSearchParams({ client_id: 'fixture-app', response_type: 'code',
      scope: 'openid email profile', redirect_uri: `${f.base}/app-callback`, kc_idp_hint: alias, state,
      code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' });
    const { cursor } = await f.stack.mailbox();
    await page.goto(`${f.base}/realms/${f.realm}/protocol/openid-connect/auth?${params}`);
    await login(page, username);
    await waitForApplicationCallback(page, f, { cursor,
      email: username === 'second-user' ? f.secondUser.email : f.fixtureUser.email });
    const callback = new URL(page.url());
    expect(callback.searchParams.get('state')).toBe(state);
    expect(callback.searchParams.has('error')).toBe(false);
    const response = await fetch(`${f.base}/realms/${f.realm}/protocol/openid-connect/token`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'fixture-app',
        code: callback.searchParams.get('code'), redirect_uri: `${f.base}/app-callback`, code_verifier: verifier }),
    });
    expect(response.status).toBe(200);
    const tokens = await response.json();
    const claims = JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64url'));
    const userinfoResponse = await fetch(`${f.base}/realms/${f.realm}/protocol/openid-connect/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfoResponse.status).toBe(200);
    const userinfo = await userinfoResponse.json();
    expect(userinfo.sub).toBe(claims.sub);
    expect(userinfo.given_name).toBe(claims.given_name);
    return { sub: claims.sub, givenName: claims.given_name, userinfoGivenName: userinfo.given_name };
  } finally { await context.close(); }
}

const accountIdentity = rows => rows.map(({ user, links }) => ({ id: user.id, username: user.username, links }));

for (const provider of ['oidc', 'saml']) for (const mode of ['IMPORT', 'FORCE']) {
  test(`${provider} maintenance mapping ${mode} reaches the application and reuses native accounts`, async ({ browser, page, f, stack }, info) => {
    const { stdout: hashOutput } = await stack.compose('exec', '-T', 'keycloak', 'sha256sum',
      '/opt/keycloak/providers/keycloak-self-service-sso-wizard.jar');
    const jarSha256 = hashOutput.split(/\s/)[0];
    expect(jarSha256).toMatch(/^[a-f0-9]{64}$/);
    if (process.env.IDP_ACCEPTANCE_EXPECTED_JAR_SHA256) expect(jarSha256).toBe(process.env.IDP_ACCEPTANCE_EXPECTED_JAR_SHA256);
    const target = await seedNativeTarget(f, provider, `native-${provider}`, { delegatedUpdates: true });
    const path = `/admin/realms/${f.realm}/identity-provider/instances/${target.alias}`;
    const mappers = await f.call(`${path}/mappers`);
    const mapper = mappers.find(item => item.config['user.attribute'] === 'firstName');
    // Owner-established native sync semantics predate invitation and first account import.
    await f.call(`${path}/mappers/${mapper.id}`, { method: 'PUT', status: 204,
      data: { ...mapper, config: { ...mapper.config, syncMode: mode } } });
    const originalMappers = await f.call(`${path}/mappers`);
    const initial = await applicationClaims(browser, f, target.alias, 'fixture-user');
    expect(initial.givenName).toBe('Fixture');
    const before = await f.federation();
    expect(before).toHaveLength(2); // Existing issuer plus one imported application user.
    expect(before.find(row => row.user.id === initial.sub)?.user.firstName).toBe('Fixture');

    const policy = maintenancePolicy(provider);
    policy.maintenanceCapabilities = ['PROFILE_MAPPINGS'];
    policy.mappings = [{ id: 'firstName', label: 'First name', target: 'firstName', required: false,
      sourceEditable: true, defaultSourceByProtocol: { [provider]: {
        kind: provider === 'oidc' ? 'OIDC_CLAIM' : 'SAML_ATTRIBUTE_NAME',
        name: provider === 'oidc' ? 'given_name' : 'firstName',
      } } }];
    const profile = await f.call(`${f.links}/profiles`, { method: 'POST', status: 201,
      data: { name: `Application ${provider} ${mode}`, policy } });
    const link = await f.call(f.links, { method: 'POST', status: 201, token: f.delegatedToken,
      data: { purpose: 'MAINTAIN', targetIdentityProviderId: target.internalId,
        profileId: profile.id, profileRevision: profile.revision } });
    await openLink(page, link);
    await page.getByTestId('next').click();
    await page.getByTestId('maintenance-mapper-firstName-select').check();
    const newSource = provider === 'oidc' ? 'family_name' : 'lastName';
    await page.getByTestId('maintenance-mapper-firstName').fill(newSource);
    const created = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
    await page.getByTestId('next').click();
    const response = await created;
    expect(response.status()).toBe(200);
    expect(response.request().postDataJSON().maintenance.mappers).toMatchObject([
      { userAttribute: 'firstName', attributeName: newSource },
    ]);
    await f.pin(provider, (await response.json()).redirectUri);
    await (await probe(page, 1)).close();
    await (await probe(page, 2)).close();
    expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
    expect(await f.federation(), 'probes must not import or update application accounts').toEqual(before);
    expect(await f.call(path)).toEqual(target);
    expect(await f.call(`${path}/mappers`)).toEqual(originalMappers);
    const activated = page.waitForResponse(r => r.url().endsWith('/session/activate') && r.request().method() === 'POST');
    await page.getByTestId('activate').click();
    expect((await activated).status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Your connection is updated.', exact: true })).toBeVisible();
    expect(await f.federation(), 'activation alone must not update user data').toEqual(before);
    expect(await f.call(path)).toEqual(provider === 'oidc'
      ? { ...target, config: { ...target.config, 'idp.setup.networkGuard': 'true' } } : target);
    expect(await f.providers()).toHaveLength(1);
    const liveMappers = await f.call(`${path}/mappers`);
    const live = liveMappers.find(item => item.id === mapper.id);
    expect(live.config.syncMode).toBe(mode);
    expect(live.config[provider === 'oidc' ? 'claim' : 'attribute.name']).toBe(newSource);
    expect(liveMappers.filter(item => item.id !== mapper.id)).toEqual(originalMappers.filter(item => item.id !== mapper.id));

    const existing = await applicationClaims(browser, f, target.alias, 'fixture-user');
    expect(existing.sub).toBe(initial.sub);
    expect(existing.givenName).toBe(mode === 'IMPORT' ? 'Fixture' : 'Person');
    const afterExisting = await f.federation();
    expect(accountIdentity(afterExisting)).toEqual(accountIdentity(before));
    expect(afterExisting.find(row => row.user.id === initial.sub)?.user.firstName).toBe(existing.givenName);
    expect(await applicationClaims(browser, f, target.alias, 'fixture-user')).toEqual(existing);
    expect(await f.federation()).toEqual(afterExisting);

    // IMPORT's existing-account behavior cannot prove the corrected source: a new account can.
    const imported = await applicationClaims(browser, f, target.alias, 'second-user');
    expect(imported.sub).not.toBe(initial.sub);
    expect(imported.givenName).toBe('Person');
    const afterImport = await f.federation();
    expect(afterImport).toHaveLength(before.length + 1);
    expect(accountIdentity(afterImport.filter(row => row.user.id !== imported.sub))).toEqual(accountIdentity(before));
    const newAccount = afterImport.find(row => row.user.id === imported.sub);
    expect(newAccount.user.firstName).toBe('Person');
    expect(newAccount.links).toHaveLength(1);
    expect(newAccount.links[0].identityProvider).toBe(target.alias);
    expect(await applicationClaims(browser, f, target.alias, 'second-user')).toEqual(imported);
    expect(await f.federation()).toEqual(afterImport);
    await info.attach('maintenance-application-evidence', { contentType: 'application/json',
      body: JSON.stringify({ project: stack.project, realm: f.realm, upstreamRealm: f.idpRealm,
        image: stack.image, jarSha256, browser: info.project.name, provider, mode,
        source: newSource, initial, existing, imported, accountCountBefore: before.length,
        accountCountAfterExisting: afterExisting.length, accountCountAfterNewImport: afterImport.length,
        probeAndActivationUsersUnchanged: true, providerIdPreserved: target.internalId,
        normalApplicationLoginUsesExplicitProviderHint: true, routingDiscoveryProven: false }, null, 2) });
  });
}
