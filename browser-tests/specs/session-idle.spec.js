import { test, expect } from '../support/fixtures.js';
import { openLink, wizardDraft, probe, activate, sessionRequest, login } from '../support/ui.js';

test.use({ sessionIdleSeconds: 60 });
test.setTimeout(300_000);

test('activity preserves work; idle invitations restart with unchanged scope and fresh tests', async ({ page, browser, f }) => {
  const organizationIds = [f.org.id, f.other.id];
  const alias = 'existing-idle-connection';
  const nativePath = `/admin/realms/${f.realm}/identity-provider/instances/${alias}`;
  await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201,
    data: { alias, providerId: 'oidc', enabled: true, config: { ...f.oidc, clientAuthMethod: 'client_secret_post',
      validateSignature: 'true', useJwksUrl: 'true' } } });
  for (const id of organizationIds) await f.call(`/admin/realms/${f.realm}/organizations/${id}/identity-providers`, {
    method: 'POST', status: 204, data: alias });
  const target = await f.call(nativePath);
  const owner = data => f.call(f.links, { method: 'POST', status: 201,
    data: { ...(data.purpose ? {} : { allowedProviderTypes: ['oidc'], organizationIds }),
      expirationSeconds: 900, requireTwoSuccessfulTests: true, ...data } });
  const rotation = await owner({ purpose: 'ROTATE_CREDENTIALS', targetIdentityProviderId: target.internalId });
  const profile = await f.mappingProfile();
  const creation = await owner({ profileId: profile.id, profileRevision: profile.revision });
  expect(creation).toMatchObject({ profileId: profile.id, profileRevision: profile.revision });
  const updatePage = await page.context().newPage();
  const entries = [{ link: rotation, page: updatePage, rotation: true }, { link: creation, page, rotation: false }];
  let liveTarget = target;
  const extraContexts = [];
  let delayedPopup;
  try {
    for (const entry of entries) {
      await openLink(entry.page, entry.link);
      entry.draft = await wizardDraft(entry.page, f, 'oidc', { rotation: entry.rotation });
      entry.original = await sessionRequest(entry.page, f, '');
      entry.provider = (await f.providers()).find(provider => provider.config['kc.setup.link.id'] === entry.link.id);
      expect(entry.provider).toBeTruthy();
      entry.cookie = (await page.context().cookies()).find(cookie => cookie.name === `kc_idp_setup_session_${entry.link.id}`);
      expect(entry.cookie).toBeTruthy();
      entry.metadata = (await f.call(f.links)).items.find(link => link.id === entry.link.id);
      expect([...entry.metadata.organizationIds].sort()).toEqual([...organizationIds].sort());
      expect(entry.metadata.connectionId).toBe(entry.rotation ? target.internalId : entry.provider.internalId);
    }
    await page.goto(creation.setupUrl);
    await expect(page.getByTestId('run-probe-1')).toBeVisible();
    expect((await sessionRequest(page, f, '/draft')).body.draftRevision).toBe(entries[1].draft.draftRevision ?? 1);
    const foreign = await browser.newContext(); extraContexts.push(foreign);
    const ticket = new URLSearchParams(new URL(creation.setupUrl).hash.slice(1)).get('ticket');
    expect((await foreign.request.post(`${f.wizard}/exchange`, { data: { ticket } })).status()).toBe(404);
    await (await probe(page, 1)).close();
    const popupPromise = page.context().waitForEvent('page');
    await page.getByTestId('run-probe-2').click();
    delayedPopup = await popupPromise;
    await expect(delayedPopup.getByRole('button', { name: /sign in/i })).toBeVisible();

    // Use the real minimum idle window: activity must work beyond the original lease, while polling must not renew it.
    for (let interval = 0; interval < 4; interval++) {
      await page.waitForTimeout(16_000);
      for (const entry of entries) {
        const renewed = entry.page.waitForResponse(response => response.url().endsWith('/session/activity'));
        await entry.page.keyboard.press('Shift');
        expect((await renewed).status()).toBe(204);
      }
    }
    for (const entry of entries) {
      const active = await sessionRequest(entry.page, f, '');
      expect(active.status).toBe(200);
      expect(active.session.expiresAt).toBeGreaterThan(entry.original.session.expiresAt);
      expect(active.body.draftCreated).toBe(true);
    }
    expect(await f.call(nativePath)).toEqual(target);
    await expect.poll(async () => Promise.all(entries.map(async entry => (await page.context().request.get(`${f.wizard}/session/bootstrap`, {
      headers: { 'X-IDP-Setup-Recover': '1', 'X-IDP-Setup-Context': entry.link.id },
    })).status())), { timeout: 75_000, intervals: [1000] }).toEqual([404, 404]);

    const contenders = [await browser.newContext(), await browser.newContext()]; extraContexts.push(...contenders);
    const claims = await Promise.all(contenders.map(context => context.request.post(`${f.wizard}/exchange`, { data: { ticket } })));
    expect(claims.map(response => response.status()).sort()).toEqual([200, 404]);
    const winner = contenders[claims.findIndex(response => response.status() === 200)];
    for (const entry of entries) {
      entry.freshPage = await winner.newPage();
      await openLink(entry.freshPage, entry.link);
      const restarted = await sessionRequest(entry.freshPage, f, '');
      expect(restarted.body).toMatchObject({ draftCreated: false, status: 'ACTIVE', purpose: entry.original.body.purpose,
        branding: entry.original.body.branding, allowedProviderTypes: entry.original.body.allowedProviderTypes,
        requireTwoSuccessfulTests: true });
      const metadata = (await f.call(f.links)).items.find(link => link.id === entry.link.id);
      for (const field of ['organizationId', 'organizationIds', 'profileId', 'profileRevision']) {
        expect(metadata[field]).toEqual(entry.metadata[field]);
      }
      expect(metadata.connectionId ?? null).toBe(entry.rotation ? target.internalId : null);
      expect((await f.providers()).some(provider => provider.internalId === entry.provider.internalId)).toBe(false);
      const stale = await foreign.request.post(`${f.wizard}/session/activate`, { data: { acceptUntestedRisk: true }, headers: {
        Cookie: `${entry.cookie.name}=${entry.cookie.value}`, 'X-IDP-Setup-Context': entry.link.id,
        'X-IDP-Setup-CSRF': entry.original.session.csrfToken,
      } });
      expect(stale.status()).toBe(404);
      const fresh = await wizardDraft(entry.freshPage, f, 'oidc', { rotation: entry.rotation });
      expect(fresh.redirectUri).toBe(entry.draft.redirectUri);
      expect((await sessionRequest(entry.freshPage, f, '/probe-result')).body.verdict).toBe('NONE');
      expect((await sessionRequest(entry.freshPage, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
      expect(await f.call(nativePath)).toEqual(liveTarget);
      if (entry.rotation) {
        await (await probe(entry.freshPage, 1)).close();
        await (await probe(entry.freshPage, 2)).close();
        await activate(entry.freshPage);
        liveTarget = await f.call(nativePath);
        expect(liveTarget.internalId).toBe(target.internalId);
      }
    }
    const createPage = entries[1].freshPage;
    const usersBefore = await f.federation();
    await login(delayedPopup, 'fixture-user');
    await expect.poll(() => delayedPopup.url().startsWith(`${f.base}/realms/${f.realm}/`)).toBe(true);
    expect((await sessionRequest(createPage, f, '/probe-result')).body.verdict).toBe('NONE');
    expect(await f.federation()).toEqual(usersBefore);
    await (await probe(createPage, 1)).close();
    await (await probe(createPage, 2)).close();
    await activate(createPage);
    const live = (await f.providers()).filter(provider => !provider.config['kc.setup.link.id']);
    expect(live).toHaveLength(2);
    for (const id of organizationIds) {
      const connected = await f.call(`/admin/realms/${f.realm}/organizations/${id}/identity-providers`);
      expect(connected.map(provider => provider.internalId).sort()).toEqual(live.map(provider => provider.internalId).sort());
    }
    const revocable = await owner({});
    const revokePage = await winner.newPage();
    await openLink(revokePage, revocable);
    await wizardDraft(revokePage, f);
    await f.call(`${f.links}/${revocable.id}`, { method: 'DELETE', status: 204 });
    expect((await f.providers()).map(provider => provider.internalId).sort()).toEqual(live.map(provider => provider.internalId).sort());
    const revokedTicket = new URLSearchParams(new URL(revocable.setupUrl).hash.slice(1)).get('ticket');
    expect((await foreign.request.post(`${f.wizard}/exchange`, { data: { ticket: revokedTicket } })).status()).toBe(404);
  } finally {
    await delayedPopup?.close(); await updatePage.close();
    for (const context of extraContexts) await context.close();
  }
});
