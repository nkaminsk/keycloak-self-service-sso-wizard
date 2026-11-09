import { test, expect, transient } from '../support/fixtures.js';
import { issuerPanel, issueInUi, openLink, wizardDraft, probe, activate, sessionRequest, applicationLogin } from '../support/ui.js';

for (const [provider, principal] of [['oidc'], ['saml', 'SUBJECT'], ['saml', 'ATTRIBUTE'], ['saml', 'FRIENDLY_ATTRIBUTE']]) {
  test(`${provider} ${principal || 'sub'}: both UIs, strict pair, recovery, activation and account reuse`, async ({ browser, page, f }, testInfo) => {
    const profile = await f.mappingProfile();
    await issuerPanel(page, f);
    const presentation = provider === 'oidc' ? { connectionDisplayName: 'Acme Workforce', showOnLoginPage: true } : undefined;
    const link = await issueInUi(page, f, provider, undefined, profile, presentation);
    const recipient = await browser.newContext();
    const wizard = await recipient.newPage();
    try {
      await openLink(wizard, link);
      await expect(wizard.getByTestId('login-page-summary')).toHaveText(presentation
        ? 'Shown as “Acme Workforce” when Keycloak knows the organization.'
        : 'Hidden from the login page.');
      const before = await f.federation();
      const draft = await wizardDraft(wizard, f, provider, { principal, customMapping: true });
      const providers = await f.providers();
      expect(providers).toHaveLength(1);
      const alias = providers[0].alias;
      const cookieBefore = (await recipient.cookies()).find(c => c.name.startsWith('kc_idp_setup_session_'));
      expect(cookieBefore).toMatchObject({ httpOnly: true, sameSite: 'Lax', path: new URL(f.wizard).pathname,
        secure: f.base.startsWith('https:') });
      const initialSession = (await sessionRequest(wizard, f, '')).session;
      const mutation = { acceptUntestedRisk: true };
      expect((await sessionRequest(wizard, f, '/activate', mutation)).status).toBe(409);
      await expect(wizard.getByTestId('activate')).toBeDisabled();
      await wizard.reload();
      expect((await sessionRequest(wizard, f, '')).body.redirectUri).toBe(draft.redirectUri);
      const first = await probe(wizard, 1);
      await first.close();
      expect((await sessionRequest(wizard, f, '/activate', mutation)).status).toBe(409);
      await wizard.reload();
      await expect(wizard.getByTestId('probe-1-result')).toBeVisible();
      const second = await probe(wizard, 2);
      await second.close();
      const proof = (await sessionRequest(wizard, f, '/probe-result')).body;
      expect(proof).toMatchObject({ run: 2, verdict: 'STABLE_CONFIRMED', subjectStable: true, sameUser: true });
      expect(proof.details.map(details => details.run)).toEqual([1, 2]);
      expect(proof.details.every(details => details.userId && details.sources.length)).toBe(true);
      expect(JSON.stringify(proof.details)).toContain('person@acme.example');
      expect(JSON.stringify(proof.details)).not.toContain(f.oidc.clientSecret);
      expect(await f.federation()).toEqual(before);
      await wizard.close();
      const reopened = await recipient.newPage();
      await reopened.goto(f.wizard);
      await expect(reopened.getByTestId('probe-2-result')).toBeVisible();
      const panels = reopened.locator('details.sso-test-details');
      await expect(panels).toHaveCount(2);
      await panels.last().locator('summary').click();
      await expect(panels.last()).toContainText('person@acme.example');
      if (provider === 'oidc' || principal === 'SUBJECT') {
        await reopened.locator('.sso-probe-card').last()
          .screenshot({ path: testInfo.outputPath(`${provider}-test-details.jpg`), type: 'jpeg', quality: 90 });
        const viewport = reopened.viewportSize();
        await reopened.setViewportSize({ width: 390, height: 844 });
        expect(await reopened.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        await reopened.locator('.sso-probe-card').last()
          .screenshot({ path: testInfo.outputPath(`${provider}-test-details-mobile.jpg`), type: 'jpeg', quality: 90 });
        if (viewport) await reopened.setViewportSize(viewport);
      }
      const another = await recipient.newPage();
      await another.goto(f.wizard);
      expect((await sessionRequest(another, f, '/probe-result')).body).toEqual(proof);
      await another.close();
      const resumedSession = (await sessionRequest(reopened, f, '')).session;
      expect(resumedSession).toEqual({ ...initialSession, expiresAt: expect.any(Number) });
      expect(resumedSession.expiresAt).toBeGreaterThanOrEqual(initialSession.expiresAt);
      expect(resumedSession.expiresAt).toBeLessThanOrEqual(link.expiresAt);
      expect((await recipient.cookies()).find(c => c.name === cookieBefore.name).value).toBe(cookieBefore.value);
      expect(await reopened.evaluate(() => ({ local: { ...localStorage }, session: { ...sessionStorage } })))
        .toEqual({ local: {}, session: {} });
      if (presentation) {
        expect((await sessionRequest(reopened, f, '/activate', { hideOnLogin: true })).status).toBe(400);
      }
      await activate(reopened);
      await f.call(`${f.links}/${link.id}`, { method: 'DELETE', status: 204 });
      const history = await f.call(`${f.links}?status=ACTIVATED`);
      expect(history.items.find(item => item.id === link.id)?.status).toBe('ACTIVATED');
      await reopened.reload();
      await expect(reopened.getByTestId('activate')).toHaveCount(0);
      expect((await sessionRequest(reopened, f, '')).body.status).toBe('ACTIVATED');
      expect((await sessionRequest(reopened, f, '/probe-result')).body.details ?? []).toEqual([]);
      expect((await sessionRequest(reopened, f, '/test', {})).status).toBe(409);
      expect((await sessionRequest(reopened, f, '/draft', { providerType: provider })).status).toBe(409);
      const ticket = new URLSearchParams(new URL(link.setupUrl).hash.slice(1)).get('ticket');
      const reused = await recipient.request.post(`${f.wizard}/exchange`, { data: { ticket } });
      expect(reused.status()).toBe(404);
      expect((await reused.json()).errorDescription).toContain('Completed links cannot be reused');
      expect(await f.providers()).toMatchObject([{ alias, hideOnLogin: !presentation,
        displayName: presentation?.connectionDisplayName ?? f.org.name }]);
      const firstId = await applicationLogin(browser, f, alias);
      const firstUsers = await f.federation();
      const secondId = await applicationLogin(browser, f, alias);
      expect(secondId).toBe(firstId);
      expect(await f.federation()).toEqual(firstUsers);
      const imported = firstUsers.find(u => u.user.id === firstId);
      expect(imported.links).toHaveLength(1);
      expect(imported.links[0].identityProvider).toBe(alias);
      expect(imported.user).toMatchObject({ email: 'person@acme.example', firstName: 'Fixture', lastName: 'Person' });
      expect(imported.user.attributes.fixtureProfile).toEqual([provider === 'oidc' ? 'Fixture' : 'employee-001']);
      if (provider === 'saml') expect(imported.user.username).toBe('person@acme.example');
      expect(firstUsers).toHaveLength(before.length + 1);
    } finally { await recipient.close(); }
  });
}

test('a different second user fails strict confirmation; restarting a fresh pair recovers', async ({ page, f }) => {
  await openLink(page, await f.issue());
  await wizardDraft(page, f);
  await (await probe(page, 1)).close();
  await (await probe(page, 2, 'second-user')).close();
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('DIFFERENT_USER');
  await expect(page.getByTestId('probe-2-result')).toContainText(/different (users|accounts)|same identity-provider account/i);
  await expect(page.getByTestId('activate')).toBeDisabled();
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
  await (await probe(page, 1)).close();
  await (await probe(page, 2)).close();
  await expect(page.getByTestId('activate')).toBeEnabled();
  expect(await f.users()).toHaveLength(1);
});

test('a transient SAML NameID cannot satisfy strict activation', async ({ page, f }) => {
  await f.call(`/admin/realms/${f.idpRealm}/clients/${f.samlClient.id}`, { method: 'PUT', status: 204,
    data: { ...f.samlClient, attributes: { ...f.samlClient.attributes, saml_name_id_format: 'transient' } } });
  await openLink(page, await f.issue('saml'));
  // Deliberately misbehaving IdP returns transient despite the wizard requesting persistent.
  await wizardDraft(page, f, 'saml');
  await (await probe(page, 1)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('TRANSIENT_FORMAT');
  await expect(page.getByTestId('activate')).toBeDisabled();
  expect(await f.users()).toHaveLength(1);
});
