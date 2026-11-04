import { test as productTest, expect } from '../support/fixtures.js';
import { releaseStack } from './stack.js';
import { issuerPanel, issueInUi, openLink, wizardDraft, probe, sessionRequest, applicationLogin } from '../support/ui.js';

const test = productTest.extend({
  stack: [async ({}, use) => {
    const stack = await releaseStack({ cluster: true, exchangeLimit: 4 });
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});

for (const provider of ['oidc', 'saml']) {
  test(`${provider}: cross-node recovery, proof replay, concurrent activation and account reuse`, async ({ page, browser, f, stack }) => {
    stack.selectNode(1);
    await issuerPanel(page, f);
    const link = await issueInUi(page, f, provider);
    const recipient = await browser.newContext();
    try {
      const wizard = await recipient.newPage();
      await openLink(wizard, link);
      await wizardDraft(wizard, f, provider);
      const original = (await sessionRequest(wizard, f, '')).session;
      const before = await f.federation();
      stack.selectNode(2);
      await wizard.reload();
      expect((await sessionRequest(wizard, f, '')).session).toEqual(original);
      stack.selectNode(1);
      let callback;
      const first = await probe(wizard, 1, 'fixture-user', { capture: request => {
        callback = { url: request.url(), method: request.method(), data: request.postDataBuffer(),
          contentType: request.headers()['content-type'] };
      } });
      stack.selectNode(2);
      const proof = (await sessionRequest(wizard, f, '/probe-result')).body;
      expect(proof.run).toBe(1);
      expect(callback).toBeTruthy();
      await Promise.all([1, 2].map(node => recipient.request.fetch(callback.url, {
        method: callback.method, ...(callback.data ? { data: callback.data } : {}),
        headers: { 'x-release-fixture-node': String(node), ...(callback.contentType ? { 'Content-Type': callback.contentType } : {}) },
      })));
      expect((await sessionRequest(wizard, f, '/probe-result')).body).toEqual(proof);
      await first.close();
      await wizard.reload();
      await (await probe(wizard, 2)).close();
      expect((await sessionRequest(wizard, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
      expect(await f.federation()).toEqual(before);
      const session = (await sessionRequest(wizard, f, '')).session;
      const results = await Promise.all([1, 2].map(node => recipient.request.post(`${f.wizard}/session/activate`, {
        data: { domain: 'acme.example', acceptUntestedRisk: false },
        headers: { 'X-IDP-Setup-CSRF': session.csrfToken, 'x-release-fixture-node': String(node) },
      })));
      expect(results.map(r => r.status())).toContain(200);
      expect(results.every(r => [200, 409].includes(r.status()))).toBe(true);
      const providers = await f.providers();
      expect(providers).toHaveLength(1);
      expect(providers[0].config['kc.setup.link.id']).toBeUndefined();
      stack.selectNode(1); await wizard.reload();
      await expect(wizard.getByRole('heading', { name: 'Your connection is active.' })).toBeVisible();
      const user1 = await applicationLogin(browser, f, providers[0].alias);
      stack.selectNode(2);
      expect(await applicationLogin(browser, f, providers[0].alias)).toBe(user1);
      expect(await f.users()).toHaveLength(before.length + 1);
      expect(stack.counts().every(count => count > 0)).toBe(true);
      console.log(`Actual proxy requests by node: ${stack.counts()}`);
    } finally { await recipient.close(); }
  });
}

test('one-time capability exchange and rate-limit budget are shared across nodes', async ({ browser, f }) => {
  const link = await f.issue();
  const capability = new URLSearchParams(new URL(link.setupUrl).hash.slice(1)).get('ticket');
  const contexts = await Promise.all([browser.newContext(), browser.newContext()]);
  try {
    // Keep this burst within one real server minute; do not fake the clock or wait across a boundary.
    await expect.poll(async () => {
      const response = await contexts[0].request.get(`${f.base}/realms/${f.realm}/.well-known/openid-configuration`);
      return new Date(response.headers().date).getUTCSeconds();
    }, { timeout: 15_000 }).toBeLessThan(50);
    const exchanges = await Promise.all(contexts.map((context, i) => context.request.post(`${f.wizard}/exchange`, {
      data: { ticket: capability }, headers: { 'x-release-fixture-node': String(i + 1) },
    })));
    expect(exchanges.map(r => r.status()).sort()).toEqual([200, 404]);
    // Two attempts above consume two of the realm's four exchange attempts this minute.
    const attempts = await Promise.all([1, 2, 1, 2].map(node => contexts[0].request.post(`${f.wizard}/exchange`, {
      data: { ticket: 'invalid-fixture-token' }, headers: { 'x-release-fixture-node': String(node) },
    })));
    expect(attempts.filter(r => r.status() === 404)).toHaveLength(2);
    expect(attempts.filter(r => r.status() === 429)).toHaveLength(2);
  } finally { await Promise.all(contexts.map(c => c.close())); }
});

test('hard node loss preserves a strict proof pair and recovered session on the surviving node', async ({ page, f, stack }) => {
  stack.selectNode(1);
  await openLink(page, await f.issue());
  await wizardDraft(page, f);
  await (await probe(page, 1)).close();
  const original = (await sessionRequest(page, f, '')).session;
  await stack.killNode(1);
  stack.selectNode(2);
  await stack.waitView([2], 1);
  await page.reload();
  expect((await sessionRequest(page, f, '')).session).toEqual(original);
  expect((await sessionRequest(page, f, '/probe-result')).body.run).toBe(1);
  await (await probe(page, 2)).close();
  expect((await sessionRequest(page, f, '/probe-result')).body.verdict).toBe('STABLE_CONFIRMED');
  expect(await f.users()).toHaveLength(1);
  expect((await sessionRequest(page, f, '/activate', { domain: 'acme.example' })).status).toBe(200);
  await stack.startNode(1);
  await stack.waitView([1, 2], 2);
  stack.selectNode(1);
  expect((await sessionRequest(page, f, '/activate', { domain: 'acme.example' })).status).toBe(200);
  expect(await f.providers()).toHaveLength(1);
});

test('outbox history cleanup runs on the cluster without webhook key or origins', async ({ f, stack }) => {
  const realm = (await f.call(`/admin/realms/${f.realm}`)).id;
  const ids = [realm, f.org.id];
  if (ids.some(id => !/^[a-zA-Z0-9._:-]+$/.test(id))) throw new Error('Unexpected fixture identifier');
  const past = Math.floor(Date.now() / 1000) - 40 * 86_400;
  // Fixed identifiers are safe because every test realm is independently created and removed.
  await stack.sql(`INSERT INTO IDP_INTEGRATION_EVENT
    (ID,REALM_ID,ORG_ID,RESOURCE_ID,CATEGORY,STATUS,REVISION,POLICY_REVISION,OCCURRED_AT)
    VALUES ('no-key-history-event','${realm}','${f.org.id}','fixture','SETUP','ACTIVE',1,1,${past});
    INSERT INTO IDP_WEBHOOK_DELIVERY
    (ID,EVENT_ID,WEBHOOK_ID,REALM_ID,ORG_ID,STATE,ATTEMPTS,NEXT_ATTEMPT_AT,LEASE_UNTIL,COMPLETED_AT)
    VALUES ('no-key-history-delivery','no-key-history-event','missing-target','${realm}','${f.org.id}','FAILED',5,${past},0,${past})`);
  await expect.poll(() => stack.sql("SELECT count(*) FROM IDP_INTEGRATION_EVENT WHERE ID='no-key-history-event'"),
    { timeout: 90_000, intervals: [1000, 3000] }).toBe('0');
  expect(await stack.sql("SELECT count(*) FROM IDP_WEBHOOK_DELIVERY WHERE ID='no-key-history-delivery'")).toBe('0');
});
