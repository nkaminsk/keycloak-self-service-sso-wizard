import { test, expect } from '../support/fixtures.js';
import { login, openLink, wizardDraft, sessionRequest } from '../support/ui.js';

for (const protocol of ['oidc', 'saml']) {
  test(protocol + ' draft rejects native account linking before any federated relationship is written', async ({ page, browser, f }) => {
    await openLink(page, await f.issue(protocol));
    await wizardDraft(page, f, protocol);
    const draft = (await f.providers())[0];
    const user = await f.user(f.realm, 'linking-user', 'linking-user@example.test');
    const realmAdmin = '/admin/realms/' + f.realm;
    const account = (await f.call(realmAdmin + '/clients?clientId=account'))[0];
    const role = await f.call(realmAdmin + '/clients/' + account.id + '/roles/manage-account-links');
    await f.call(realmAdmin + '/users/' + user.id + '/role-mappings/clients/' + account.id,
      { method: 'POST', status: 204, data: [role] });
    await f.client(f.realm, { clientId: 'linking-application', protocol: 'openid-connect', enabled: true,
      publicClient: true, standardFlowEnabled: true, fullScopeAllowed: true, redirectUris: [f.base + '/link-callback'] });
    const actions = await f.call(realmAdmin + '/authentication/required-actions');
    const linking = actions.find(action => action.alias === 'idp_link');
    expect(linking, 'native AIA linking action must exist for this regression').toBeTruthy();
    await f.call(realmAdmin + '/authentication/required-actions/idp_link',
      { method: 'PUT', status: 204, data: { ...linking, enabled: true } });
    const isolated = await browser.newContext();
    try {
      const linkPage = await isolated.newPage();
      const params = new URLSearchParams({ client_id: 'linking-application', response_type: 'code', scope: 'openid',
        redirect_uri: f.base + '/link-callback', kc_action: 'idp_link:' + draft.alias });
      await linkPage.goto(f.base + '/realms/' + f.realm + '/protocol/openid-connect/auth?' + params);
      await login(linkPage, 'linking-user');
      const confirm = linkPage.getByRole('button', { name: 'Continue', exact: true });
      await expect(confirm).toBeVisible();
      await confirm.click();
      // Complete the vulnerable path if it reaches upstream login, then assert its persistent side effect.
      if (linkPage.url().includes('/realms/' + f.idpRealm + '/')) await login(linkPage, 'fixture-user');
      await expect.poll(() => f.call(realmAdmin + '/users/' + user.id + '/federated-identity')).toEqual([]);
      expect(linkPage.url()).not.toContain('/link-callback?');
      expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
    } finally { await isolated.close(); }
  });
}

test('restored probe callback refuses a preexisting linked identity before native existing-user login', async ({ page, browser, f }) => {
  await openLink(page, await f.issue('oidc'));
  await wizardDraft(page, f);
  const draft = (await f.providers())[0];
  const user = await f.user(f.realm, 'already-linked', 'already-linked@example.test');
  const realmAdmin = '/admin/realms/' + f.realm;
  await f.call(realmAdmin + '/users/' + user.id + '/federated-identity/' + encodeURIComponent(draft.alias),
    { method: 'POST', status: 204, data: { identityProvider: draft.alias, userId: f.fixtureUser.id, userName: 'fixture-user' } });
  const started = await sessionRequest(page, f, '/test', {});
  const isolated = await browser.newContext();
  try {
    const callback = await isolated.newPage();
    let issuedCode = false;
    callback.on('request', request => {
      const url = new URL(request.url());
      if (url.pathname.endsWith('/idp-setup') && url.searchParams.has('code')) issuedCode = true;
    });
    const deniedCallback = callback.waitForResponse(response =>
      new URL(response.url()).pathname === `/realms/${f.realm}/broker/${draft.alias}/endpoint`);
    await callback.goto(started.body.testUrl);
    await login(callback, 'fixture-user');
    expect((await deniedCallback).status()).toBe(403);
    expect(issuedCode, 'an existing account must never receive an application code through a draft').toBe(false);
    expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
    expect((await f.providers())[0].config['kc.setup.link.id']).toBeTruthy();
  } finally { await isolated.close(); }
});
