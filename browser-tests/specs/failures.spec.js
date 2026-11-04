import { test, expect } from '../support/fixtures.js';
import { openLink, wizardDraft, login, probe, sessionRequest } from '../support/ui.js';

test('wrong password can be corrected in the popup without creating users or extra proof', async ({ page, f }) => {
  await openLink(page, await f.issue());
  await wizardDraft(page, f);
  const popupPromise = page.context().waitForEvent('page');
  await page.getByTestId('run-probe-1').click();
  const popup = await popupPromise;
  await login(popup, 'fixture-user', 'deliberately-incorrect');
  await expect(popup.getByText(/Invalid username or password/)).toBeVisible();
  expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
  await login(popup, 'fixture-user');
  await expect(popup.getByRole('heading', { name: 'Returning to setup' })).toBeVisible();
  await expect(page.getByTestId('probe-1-result')).toBeVisible();
  expect((await sessionRequest(page, f, '/probe-result')).body.run).toBe(1);
  expect(await f.users()).toHaveLength(1);
  await popup.close();
});

test('closing or cancelling a popup permits a fresh pair without reloading the draft', async ({ page, f }) => {
  await openLink(page, await f.issue());
  const draft = await wizardDraft(page, f);
  const popupPromise = page.context().waitForEvent('page');
  await page.getByTestId('run-probe-1').click();
  const popup = await popupPromise;
  await expect(popup.getByRole('button', { name: /Sign in/i })).toBeVisible();
  await popup.close();
  await expect(page.getByTestId('run-probe-1')).toBeEnabled();
  expect((await sessionRequest(page, f, '')).body.redirectUri).toBe(draft.redirectUri);
  expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
  const cancelledPopup = page.context().waitForEvent('page');
  await page.getByTestId('run-probe-1').click();
  const cancelled = await cancelledPopup;
  await expect(cancelled.getByRole('button', { name: /Sign in/i })).toBeVisible();
  await page.getByTestId('cancel-probe').click();
  await expect.poll(() => cancelled.isClosed()).toBe(true);
  await expect(page.getByTestId('run-probe-1')).toBeEnabled();
  expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
  await (await probe(page, 1)).close();
  await (await probe(page, 2)).close();
  await expect(page.getByTestId('activate')).toBeEnabled();
  expect(await f.providers()).toHaveLength(1);
  expect(await f.users()).toHaveLength(1);
});

for (const provider of ['oidc', 'saml']) {
  test(`${provider} wrong credential cannot create proof or bypass strict activation`, async ({ page, f }) => {
    await openLink(page, await f.issue(provider));
    const options = { secret: 'incorrect-client-secret' };
    if (provider === 'saml') {
      const keys = await f.call('/admin/realms/master/keys');
      options.certificate = keys.keys.find(key => key.kid === keys.active.RS256).certificate;
      expect(options.certificate).not.toBe(f.saml.signingCertificates[0]);
    }
    await wizardDraft(page, f, provider, options);
    const popupPromise = page.context().waitForEvent('page');
    await page.getByTestId('run-probe-1').click();
    const popup = await popupPromise;
    const callback = popup.waitForResponse(response => response.url().includes('/broker/')
      && response.url().includes('/endpoint'));
    await login(popup, 'fixture-user');
    await callback;
    expect((await sessionRequest(page, f, '/probe-result')).body.available).toBe(false);
    expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: true })).status).toBe(409);
    expect(await f.users()).toHaveLength(1);
    await expect(page.getByTestId('activate')).toBeDisabled();
    await popup.close();
  });
}
