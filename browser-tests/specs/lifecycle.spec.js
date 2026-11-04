import { test, expect } from '../support/fixtures.js';
import { openLink, wizardDraft, probe, sessionRequest } from '../support/ui.js';

test('server link expiry rejects a previously exchanged recipient without extending it', async ({ page, f }) => {
  const link = await f.issue('oidc', { expirationSeconds: 10 });
  await openLink(page, link);
  const initial = (await sessionRequest(page, f, '')).session;
  expect(initial.expiresAt).toBeLessThanOrEqual(link.expiresAt);
  const read = () => page.context().request.get(`${f.wizard}/session`, { headers: { 'X-IDP-Setup-Context': link.id } });
  expect((await read()).status(), 'prove that this selected session was valid before waiting for real expiry').toBe(200);
  await expect.poll(async () => (await read()).status(), { timeout: 20_000 }).toBe(404);
  await page.reload();
  await expect(page.getByText('Setup unavailable', { exact: true })).toBeVisible();
  expect(await f.providers()).toHaveLength(0);
});

test('lost activation response recovers completion and never creates a second live connection', async ({ page, f }) => {
  await openLink(page, await f.issue());
  await wizardDraft(page, f);
  await (await probe(page, 1)).close();
  await (await probe(page, 2)).close();
  const before = (await f.providers())[0].internalId;
  await page.route('**/session/activate', async route => {
    const response = await route.fetch();
    expect(response.status()).toBe(200);
    await route.abort('connectionreset');
  });
  if (await page.getByTestId('domain-select').count()) await page.getByTestId('domain-select').selectOption('acme.example');
  await page.getByTestId('activate').click();
  await expect.poll(async () => (await f.providers())[0].config['kc.setup.link.id']).toBeUndefined();
  await page.unroute('**/session/activate');
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Your connection is active.' })).toBeVisible();
  const providers = await f.providers();
  expect(providers).toHaveLength(1);
  expect(providers[0].internalId).toBe(before);
  expect((await sessionRequest(page, f, '/activate', { acceptUntestedRisk: false })).status).toBe(200);
});
