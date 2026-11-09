import { expect } from '@playwright/test';
import { createHash, randomBytes } from 'node:crypto';
import { password } from './fixtures.js';
import { waitForApplicationCallback } from './native-email.js';

export async function login(page, username, pass = password) {
  await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
  let usernameField = page.getByRole('textbox', { name: /username|email/i });
  if (!await usernameField.count() && username !== 'fixture-user') {
    await page.getByRole('button', { name: 'Restart login', exact: true }).click();
    usernameField = page.getByRole('textbox', { name: /username|email/i });
    await expect(usernameField).toBeVisible();
  }
  if (await usernameField.count()) await usernameField.fill(username);
  // Organization-enabled realms use Keycloak's native username-first page.
  if (!await page.getByLabel('Password', { exact: true }).count()) {
    await page.getByRole('button', { name: /sign in/i }).click();
  }
  await page.getByLabel('Password', { exact: true }).fill(pass);
  await page.getByRole('button', { name: /sign in/i }).click();
}

export async function issuerPanel(page, f, master = false) {
  const accessReady = master ? undefined : page.waitForResponse(response => response.url().endsWith(`${f.links}/access`)
    && response.request().method() === 'GET');
  await page.goto(master ? `${f.base}/realms/master/idp-setup/admin` : f.admin);
  await login(page, master ? 'admin' : 'issuer', master ? 'browser-fixture-only' : password);
  if (master) {
    await expect(page.getByRole('heading', { name: 'Links', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Connections', exact: true }).click();
    await selectWorkspaceRealm(page, f.realm);
    await expect(page.getByRole('grid', { name: 'Existing SSO connections', exact: true })).toBeVisible();
  } else {
    await expect(page.getByRole('heading', { name: 'SSO connection setup', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Organizations & connections', exact: true }).click();
  }
  if (!master) {
    await accessReady;
    await expect(page.getByRole('region', { name: 'Organizations and connections', exact: true })
      .getByRole('button', { name: 'Refresh', exact: true })).toBeVisible();
  }
}

export async function selectWorkspaceRealm(page, realm, scope = page) {
  const picker = scope.getByRole('combobox', { name: 'Realm', exact: true });
  const realmScope = scope.getByRole('radio', { name: /^Realm (profiles|settings)$/ });
  await expect(picker.or(realmScope).first()).toBeVisible();
  if (await realmScope.count()) await realmScope.check();
  await picker.fill(realm);
  const escaped = realm.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const options = scope.getByRole('option');
  const option = options.filter({ has: page.getByText(realm, { exact: true }) })
    .or(options.filter({ hasText: new RegExp(`(?:^|\\s)${escaped}(?=\\s|$)`) }));
  const label = await option.locator('strong').innerText();
  await option.click();
  await expect(picker).toHaveValue(label);
}

export async function openConnections(page, f) {
  const focused = page.getByRole('button', { name: 'Connections', exact: true });
  await (await focused.count() ? focused : page.getByRole('button', { name: 'Organizations & connections', exact: true })).click();
  if (await focused.count()) {
    await selectWorkspaceRealm(page, f.realm);
    if (f.org) {
      await page.getByRole('combobox', { name: 'Organization', exact: true }).fill(f.org.id);
      await page.getByRole('option').filter({ has: page.getByText(f.org.name, { exact: true }) }).click();
    } else {
      await page.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true }).check();
    }
    await expect(page.getByRole('grid', { name: 'Existing SSO connections', exact: true })).toBeVisible();
    return;
  }
  const back = page.getByRole('button', { name: 'Back to organizations', exact: true });
  if (await back.count()) await back.click();
  if (f.org) {
    await page.getByRole('textbox', { name: 'Search organizations' }).fill(f.org.name);
    await page.getByRole('button', { name: 'Search organizations', exact: true }).click();
    await page.getByRole('button', { name: `View connections for ${f.org.name}`, exact: true }).click();
  } else {
    const realmConnections = page.getByRole('button', { name: 'Connections without an organization', exact: true });
    if (await realmConnections.count()) await realmConnections.click();
  }
}

export async function openConnectionUpdate(page, f, target) {
  await openConnections(page, f);
  await page.getByTestId(`update-connection-${target.internalId}`).click();
  const modal = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  await expect(modal.getByRole('radio', { name: 'Update an existing connection' })).toBeChecked();
  await expect(modal.getByRole('combobox', { name: 'Existing connection' })).toHaveValue(target.internalId);
  return modal;
}

export async function issueInUi(page, f, provider = 'oidc', target, profile, presentation) {
  let modal;
  if (target) modal = await openConnectionUpdate(page, f, target);
  else {
    await page.getByTestId('create-link').click();
    modal = page.getByRole('dialog', { name: 'Create setup link', exact: true });
    if (f.org) await modal.getByRole('checkbox', { name: f.org.name, exact: true }).check();
    else await modal.getByRole('checkbox', { name: 'Realm Connection (no orgs)', exact: true }).check();
    await modal.getByLabel(provider === 'oidc' ? 'SAML' : 'OIDC', { exact: true }).uncheck();
    if (presentation) {
      await modal.getByRole('textbox', { name: 'Connection display name', exact: true }).fill(presentation.connectionDisplayName);
      await modal.getByRole('checkbox', { name: 'Show as a button on the login page', exact: true }).setChecked(presentation.showOnLoginPage);
    }
  }
  await modal.getByLabel('Require two successful sign-in tests', { exact: true }).check();
  if (profile) {
    const preview = page.waitForResponse(r => r.url().endsWith(`/profiles/${profile.id}/preview`) && r.request().method() === 'POST');
    await modal.getByRole('combobox', { name: 'Setup profile' }).selectOption(profile.id);
    const previewResponse = await preview;
    expect(previewResponse.status()).toBe(200);
    const rules = await previewResponse.json();
    expect(rules).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
    await expect(modal.getByRole('combobox', { name: 'Setup profile' })).toHaveValue(profile.id);
    await expect(modal.getByRole('heading', {
      name: `Info alert: ${rules.policy.branding.name} · revision ${profile.revision}`, exact: true,
    })).toBeVisible();
  }
  const responsePromise = page.waitForResponse(r => r.url().endsWith(f.links) && r.request().method() === 'POST');
  await modal.getByRole('button', { name: 'Create', exact: true }).click();
  const response = await responsePromise;
  expect(response.status()).toBe(201);
  const issuedRequest = response.request().postDataJSON();
  if (presentation) expect(issuedRequest).toMatchObject(presentation);
  if (profile) expect(issuedRequest).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
  if (!target) expect(issuedRequest).not.toHaveProperty('allowedDomains');
  const link = await response.json();
  if (presentation) expect(link).toMatchObject(presentation);
  if (profile) expect(link).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
  expect(link.requireTwoSuccessfulTests).toBe(true);
  await expect(page.getByRole('dialog', { name: 'Setup link created' })).toBeVisible();
  await expect(page.getByTestId('created-setup-url')).toContainText(link.setupUrl);
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  return link;
}

export async function openLink(page, link) {
  await page.goto(link.setupUrl);
  await expect(page.getByTestId('next')).toBeVisible();
  await expect(page).toHaveURL(url => url.pathname.endsWith('/idp-setup') &&
    url.searchParams.get('setup') === link.id && url.hash === '');
}

export async function wizardDraft(page, f, provider = 'oidc', options = {}) {
  let registration;
  await page.getByTestId('next').click();
  if (!options.rotation) {
    await expect(page.getByTestId('redirect-uri')).toBeVisible();
    const providersBefore = await f.providers();
    const planned = await sessionRequest(page, f, `/registration/${provider}`);
    expect(planned.status).toBe(200);
    registration = planned.body;
    expect(registration).toMatchObject({ providerType: provider, temporaryTestCallback: false });
    await expect(page.getByTestId('redirect-uri').locator('input')).toHaveValue(registration.redirectUri);
    expect(await f.providers(), 'registration must not create a provider').toEqual(providersBefore);
    await f.pin(provider, registration.redirectUri);
    await page.getByTestId('next').click();
    await page.getByTestId('metadata-mode-manual').click();
    // The issuer names the connection now; advanced settings are opened only for a requested binding.
    if (options.requestBinding) {
      await page.getByTestId('advanced-settings').click();
      await page.getByTestId('request-binding').selectOption(options.requestBinding);
      await page.getByTestId('advanced-settings').click();
    }
  } else {
    const providersBefore = await f.providers();
    const planned = await sessionRequest(page, f, `/registration/${provider}`);
    expect(planned.status).toBe(200);
    registration = planned.body;
    expect(registration).toMatchObject({ providerType: provider, temporaryTestCallback: true });
    expect(await f.providers(), 'planning a test callback must not alter the live target').toEqual(providersBefore);
    await f.pin(provider, registration.redirectUri);
  }
  if (provider === 'oidc') {
    if (!options.rotation) {
      for (const [id, key] of Object.entries({ 'authorization-url': 'authorizationUrl', 'token-url': 'tokenUrl',
        'userinfo-url': 'userInfoUrl', 'jwks-url': 'jwksUrl', issuer: 'issuer', 'client-id': 'clientId' })) {
        await page.getByTestId(id).fill(f.oidc[key]);
      }
    }
    await page.getByTestId('client-secret').fill(options.secret || f.oidc.clientSecret);
  } else {
    if (!options.rotation) {
      await page.getByTestId('entity-id').fill(f.saml.entityId);
      await page.getByTestId('sso-url').fill(f.saml.singleSignOnServiceUrl);
    }
    await page.locator('textarea#signing-certificate').fill(options.certificate || f.saml.signingCertificates[0]);
  }
  if (!options.rotation) {
    await page.getByTestId('next').click();
    await expect(page.getByRole('heading', { name: 'Map claims' })).toBeVisible();
    if (provider === 'saml') {
      await page.getByRole('combobox', { name: 'User identity source' }).selectOption(options.principal || 'SUBJECT');
      if (options.principal && options.principal !== 'SUBJECT') {
        await page.getByRole('textbox', { name: 'Identity attribute' }).fill(options.attribute ||
          (options.principal === 'ATTRIBUTE' ? 'urn:fixture:employee' : 'employeeId'));
      }
      if (options.nameId) await page.getByRole('combobox', { name: 'Requested NameID format' }).selectOption(options.nameId);
    }
    if (options.customMapping) {
      await page.getByRole('textbox', { name: 'Fixture profile source', exact: true })
        .fill(provider === 'saml' ? 'urn:fixture:employee' : 'given_name');
    }
  }
  const draftPromise = page.waitForResponse(r => r.url().endsWith('/session/draft') && r.request().method() === 'POST');
  await page.getByTestId('next').click();
  const draftResponse = await draftPromise;
  expect(draftResponse.status()).toBe(200);
  const draft = await draftResponse.json();
  if (registration) expect(draft.redirectUri, 'the copied early callback must remain valid').toBe(registration.redirectUri);
  await expect(page.getByTestId('run-probe-1')).toBeVisible();
  await f.pin(provider, draft.redirectUri);
  return draft;
}

export async function sessionRequest(page, f, path, data, options = {}) {
  return page.evaluate(async ({ base, path, data, options }) => {
    const contextId = new URL(location.href).searchParams.get('setup');
    const contextHeaders = contextId ? { 'X-IDP-Setup-Context': contextId } : {};
    const bootstrap = await fetch(`${base}/session/bootstrap`, { headers: { 'X-IDP-Setup-Recover': '1', ...contextHeaders } });
    const session = bootstrap.ok ? await bootstrap.json() : {};
    const response = await fetch(`${base}/session${path}`, {
      method: options.method || (data === undefined ? 'GET' : 'POST'),
      headers: { 'Content-Type': 'application/json', ...contextHeaders, ...(options.noCsrf ? {} : {
        'X-IDP-Setup-CSRF': options.csrf || session.csrfToken,
      }) }, body: data === undefined ? undefined : JSON.stringify(data),
    });
    return { status: response.status, body: await response.json().catch(() => null), session };
  }, { base: f.wizard, path, data, options });
}

export async function probe(page, run = 1, username = 'fixture-user', options = {}) {
  const popupPromise = page.context().waitForEvent('page');
  await page.getByTestId(`run-probe-${run}`).click();
  const popup = await popupPromise;
  if (options.capture) popup.on('request', req => {
    if (req.url().includes('/broker/') && req.url().includes('/endpoint')) options.capture(req);
  });
  const signIn = popup.getByRole('button', { name: /sign in/i });
  const complete = popup.getByRole('heading', { name: 'Returning to setup', exact: true });
  if (run === 2) await expect(signIn).toBeVisible(); // A second test must force actual reauthentication.
  else await expect(signIn.or(complete)).toBeVisible(); // First SAML test may use existing upstream SSO.
  if (await signIn.isVisible()) await login(popup, username);
  await expect(complete).toBeVisible();
  await expect(popup.getByRole('heading', { name: 'Info alert: Sign-in response received', exact: true })).toBeVisible();
  await expect(popup.locator('.pf-v5-c-alert.pf-m-success')).toHaveCount(0);
  await expect(page.getByTestId(`probe-${run}-result`)).toBeVisible();
  await expect(page.getByTestId('run-probe-1')).toBeEnabled();
  return popup;
}

export async function activate(page) {
  const domain = page.getByTestId('domain-select');
  if (await domain.count()) await domain.selectOption('acme.example');
  const responsePromise = page.waitForResponse(r => r.url().endsWith('/session/activate'));
  await page.getByTestId('activate').click();
  expect((await responsePromise).status()).toBe(200);
  await expect(page.getByRole('heading', { name: /Your connection is active\.|Your credential is current\./ })).toBeVisible();
}

export async function applicationLogin(browser, f, alias) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.route(`${f.base}/app-callback*`, route => route.fulfill({ contentType: 'text/html', body: '<h1>Application callback</h1>' }));
    const verifier = randomBytes(32).toString('base64url');
    const state = randomBytes(16).toString('hex');
    const params = new URLSearchParams({ client_id: 'fixture-app', response_type: 'code', scope: 'openid email profile',
      redirect_uri: `${f.base}/app-callback`, kc_idp_hint: alias, state,
      code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' });
    const { cursor } = await f.stack.mailbox();
    await page.goto(`${f.base}/realms/${f.realm}/protocol/openid-connect/auth?${params}`);
    await login(page, 'fixture-user');
    await waitForApplicationCallback(page, f, { cursor, email: f.fixtureUser.email });
    const callback = new URL(page.url());
    expect(callback.searchParams.get('state')).toBe(state);
    expect(callback.searchParams.has('error')).toBe(false);
    const response = await fetch(`${f.base}/realms/${f.realm}/protocol/openid-connect/token`, { method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({
        grant_type: 'authorization_code', client_id: 'fixture-app', code: callback.searchParams.get('code'),
        redirect_uri: `${f.base}/app-callback`, code_verifier: verifier,
      }) });
    expect(response.status).toBe(200);
    const tokens = await response.json();
    return JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64url')).sub;
  } finally { await context.close(); }
}
