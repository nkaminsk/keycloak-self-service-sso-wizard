import { createHmac, randomUUID } from 'node:crypto';
import { test as productTest, expect } from '../support/fixtures.js';
import { releaseStack } from './stack.js';
import { issuerPanel } from '../support/ui.js';
import { configureNotification, notificationPath, notificationState } from './notification.js';

const test = productTest.extend({
  stack: [async ({}, use) => {
    const stack = await releaseStack({ cluster: true, outbox: true });
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});
const seconds = () => Math.floor(Date.now() / 1000);
const day = 86_400;
const literal = value => {
  if (!/^[a-zA-Z0-9._:-]+$/.test(value)) throw new Error('Unexpected fixture identifier');
  return `'${value}'`;
};
const scope = f => `${f.links}/organizations/${f.org.id}/integrations`;
async function hook(f, path = '/fast') {
  return configureNotification(f, path);
}
async function stats(stack, node) {
  const result = await stack.compose('exec', '-T', `receiver${node}`, 'node', '-e',
    "fetch('http://127.0.0.1:8099/stats').then(r=>r.text()).then(t=>process.stdout.write(t))");
  return JSON.parse(result.stdout);
}
async function seed(f, stack, target, count, { at = seconds(), state = 'PENDING', completedAt = null,
  leaseUntil = 0, attempts = 0, nextAt = at } = {}) {
  const realm = (await f.call(`/admin/realms/${f.realm}`)).id;
  const events = Array.from({ length: count }, () => ({ id: randomUUID(), delivery: randomUUID() }));
  await stack.sql(`INSERT INTO IDP_INTEGRATION_EVENT
    (ID,REALM_ID,ORG_ID,RESOURCE_ID,CATEGORY,STATUS,REVISION,POLICY_REVISION,OCCURRED_AT) VALUES
    ${events.map(e => `(${literal(e.id)},${literal(realm)},${literal(f.org.id)},'fixture-resource','SETUP','ACTIVE',1,1,${at})`).join(',')};
    INSERT INTO IDP_WEBHOOK_DELIVERY
    (ID,EVENT_ID,WEBHOOK_ID,REALM_ID,ORG_ID,STATE,ATTEMPTS,NEXT_ATTEMPT_AT,LEASE_UNTIL,LEASE_TOKEN,COMPLETED_AT) VALUES
    ${events.map(e => `(${literal(e.delivery)},${literal(e.id)},${literal(target)},${literal(realm)},${literal(f.org.id)},${literal(state)},${attempts},${nextAt},${leaseUntil},${leaseUntil ? literal(randomUUID()) : 'NULL'},${completedAt ?? 'NULL'})`).join(',')}`);
  return events;
}

test('two nodes serialize one realm notification and enforce retained history without organization mutation', { tag: '@server' }, async ({ f }) => {
  const initial = await notificationState(f);
  const attempts = await Promise.all(Array.from({ length: 12 }, async (_, i) => {
    const response = await fetch(`${f.base}${notificationPath(f)}`, { method: 'PUT', headers: {
      Authorization: `Bearer ${f.token}`, 'Content-Type': 'application/json',
      'x-release-fixture-node': String(i % 2 + 1),
    }, body: JSON.stringify({ expectedId: initial.id, expectedRevision: initial.revision,
      url: 'http://127.0.0.1:8099/fast' }) });
    await response.arrayBuffer(); // Do not put one-time secrets into assertion diagnostics.
    return response.status;
  }));
  expect(attempts.filter(status => status === 200)).toHaveLength(1);
  expect(attempts.filter(status => status === 412)).toHaveLength(11);
  const removedRoute = await fetch(`${f.base}${f.links}/organizations/${f.other.id}/integrations/webhooks`, {
    method: 'POST', headers: { Authorization: `Bearer ${f.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://127.0.0.1:8099/fast' }),
  });
  // Native RESTEasy rejects an unsupported method; there is no compatibility handler or response schema.
  expect(removedRoute.status).toBe(405);
  expect((removedRoute.headers.get('allow') || '').split(/\s*,\s*/)).not.toContain('POST');
  await removedRoute.arrayBuffer();
  await f.call(`${scope(f)}/outbox`, { token: f.delegatedToken, status: 403 });
  let target = await notificationState(f);
  for (let index = 1; index < 20; index++) {
    const next = await configureNotification(f, index % 2 ? '/slow' : '/fast', target);
    expect(next.id).not.toBe(target.id);
    expect(next.secret).toBeTruthy();
    target = next;
  }
  await f.call(notificationPath(f), { method: 'PUT', status: 409, data: {
    expectedId: target.id, expectedRevision: target.revision, url: 'http://127.0.0.1:8099/failure',
  } });
  const disabled = await configureNotification(f, null, target);
  expect(disabled.configured).toBe(false);
  await f.call(notificationPath(f), { method: 'PUT', status: 409, data: {
    expectedId: disabled.id, expectedRevision: disabled.revision, url: 'http://127.0.0.1:8099/fast',
  } });
});

test('cluster workers drain signed backlog while slow requests leave cleanup running', { tag: '@server' }, async ({ f, stack }) => {
  const target = await hook(f, '/slow');
  const start = Date.now();
  const events = await seed(f, stack, target.id, 24);
  const ids = new Set(events.map(e => e.id));
  const old = await seed(f, stack, target.id, 1, { at: seconds() - 40 * day,
    state: 'DELIVERED', completedAt: seconds() - 40 * day, attempts: 1 });
  await expect.poll(async () => Number(await stack.sql(`SELECT count(*) FROM IDP_WEBHOOK_DELIVERY WHERE ID=${literal(old[0].delivery)}`)),
    { timeout: 20_000, intervals: [500, 1000] }).toBe(0);
  await expect.poll(async () => {
    const all = (await Promise.all([stats(stack, 1), stats(stack, 2)])).flatMap(s => s.events);
    return new Set(all.filter(e => ids.has(e.id)).map(e => e.id)).size;
  }, { timeout: 60_000, intervals: [500, 1000] }).toBe(events.length);
  await expect.poll(async () => Number(await stack.sql(`SELECT count(*) FROM IDP_WEBHOOK_DELIVERY WHERE EVENT_ID IN (${events.map(e => literal(e.id)).join(',')}) AND STATE='DELIVERED'`)),
    { timeout: 15_000 }).toBe(events.length);
  const reports = await Promise.all([stats(stack, 1), stats(stack, 2)]);
  const received = reports.flatMap(s => s.events).filter(e => ids.has(e.id));
  expect(received).toHaveLength(events.length);
  for (const event of received) {
    expect(event.signature).toBe(`sha256=${createHmac('sha256', Buffer.from(target.secret, 'base64')).update(`${event.id}.${event.body}`).digest('hex')}`);
    expect(JSON.parse(event.body).organizationId).toBe(f.org.id);
  }
  expect(Math.max(...reports.map(s => s.maxInFlight))).toBeGreaterThanOrEqual(2);
  console.log(JSON.stringify({ fixture: 'outbox-capacity', deliveries: events.length,
    elapsedMs: Date.now() - start, receiverDelayMs: 1500, workersPerNode: 2,
    nodes: 2, maximumReceiverConcurrency: reports.map(s => s.maxInFlight) }));
});

test('organizations share one signed destination and replacement never redirects captured deliveries', { tag: '@server' }, async ({ f, stack }) => {
  const original = await hook(f, '/failure');
  const held = await seed(f, stack, original.id, 1, { nextAt: seconds() + day });
  const replacement = await hook(f, '/fast');
  await stack.sql(`UPDATE IDP_WEBHOOK_DELIVERY SET NEXT_ATTEMPT_AT=0 WHERE ID=${literal(held[0].delivery)}`);
  const links = [await f.issue(), await f.call(f.links, { method: 'POST', status: 201, data: {
    organizationId: f.other.id, allowedProviderTypes: ['oidc'],
    expirationSeconds: 3600, requireTwoSuccessfulTests: true,
  } })];
  const wanted = new Set(links.map(link => link.id));
  await expect.poll(async () => {
    const reports = await Promise.all([stats(stack, 1), stats(stack, 2)]);
    return reports.flatMap(report => report.events).filter(event => wanted.has(JSON.parse(event.body).resourceId)).length;
  }, { timeout: 20_000 }).toBe(2);
  const all = (await Promise.all([stats(stack, 1), stats(stack, 2)])).flatMap(report => report.events);
  for (const event of all.filter(event => wanted.has(JSON.parse(event.body).resourceId))) {
    expect(event.path).toBe('/fast');
    expect(event.signature).toBe(`sha256=${createHmac('sha256', Buffer.from(replacement.secret, 'base64')).update(`${event.id}.${event.body}`).digest('hex')}`);
  }
  expect(all.filter(event => event.id === held[0].id)).toHaveLength(0);
  expect(await stack.sql(`SELECT WEBHOOK_ID FROM IDP_WEBHOOK_DELIVERY WHERE ID=${literal(held[0].delivery)}`)).toBe(original.id);
  const realm = (await f.call(`/admin/realms/${f.realm}`)).id;
  expect(await stack.sql(`SELECT count(*) FROM IDP_WEBHOOK_DELIVERY WHERE REALM_ID=${literal(realm)} AND WEBHOOK_ID=${literal(replacement.id)}`)).toBe('2');
});

test('over-cap destination data rolls back native lifecycle writes and recovers after reconciliation', { tag: '@server' }, async ({ f, stack }) => {
  const target = await hook(f);
  await f.issue(); // Establish the same caller and request as valid before creating over-cap fixture data.
  const before = await f.call(f.links);
  const realm = (await f.call(`/admin/realms/${f.realm}`)).id;
  const count = table => stack.sql(`SELECT count(*) FROM ${table} WHERE REALM_ID=${literal(realm)} AND ORG_ID=${literal(f.org.id)}`);
  const eventsBefore = await count('IDP_INTEGRATION_EVENT');
  const deliveriesBefore = await count('IDP_WEBHOOK_DELIVERY');
  const extra = randomUUID();
  // Seed two enabled realm targets so the lifecycle write reaches its capacity guard.
  // No delivery references this intentionally undecryptable copied fixture target.
  await stack.sql(`INSERT INTO IDP_WEBHOOK_TARGET
    (ID,REALM_ID,ORG_ID,TARGET_URL,APPROVED_ORIGIN,KEY_CIPHERTEXT,ENABLED,REVISION)
    SELECT ${literal(extra)},REALM_ID,ORG_ID,TARGET_URL,APPROVED_ORIGIN,KEY_CIPHERTEXT,TRUE,1
    FROM IDP_WEBHOOK_TARGET WHERE ID=${literal(target.id)}`);
  const response = await fetch(f.base + f.links, { method: 'POST', headers: {
    Authorization: `Bearer ${f.delegatedToken}`, 'Content-Type': 'application/json',
  }, body: JSON.stringify({ organizationId: f.org.id, allowedProviderTypes: ['oidc'],
    expirationSeconds: 3600, requireTwoSuccessfulTests: true }) });
  await response.arrayBuffer();
  expect(response.status).toBe(500);
  expect((await f.call(f.links)).total).toBe(before.total);
  expect(await count('IDP_INTEGRATION_EVENT')).toBe(eventsBefore);
  expect(await count('IDP_WEBHOOK_DELIVERY')).toBe(deliveriesBefore);
  await stack.sql(`UPDATE IDP_WEBHOOK_TARGET SET ENABLED=FALSE,DISABLED_AT=${seconds()} WHERE ID=${literal(extra)}`);
  await f.issue();
  expect((await f.call(f.links)).total).toBe(before.total + 1);
});

test('retention expires old backlog and preserves referenced history and live leases', { tag: '@server' }, async ({ f, stack }) => {
  const target = await hook(f, '/fast');
  // Keep old pending work out of claim eligibility so cleanup owns the transition under test.
  const pending = await seed(f, stack, target.id, 1, { at: seconds() - 8 * day, nextAt: seconds() + day });
  const live = await seed(f, stack, target.id, 1, { at: seconds() - 40 * day,
    state: 'LEASED', leaseUntil: seconds() + 300, attempts: 5 });
  const terminal = await seed(f, stack, target.id, 1, { at: seconds() - 40 * day,
    state: 'FAILED', completedAt: seconds() - 31 * day, attempts: 5 });
  const unreferenced = await hook(f, '/slow');
  await configureNotification(f, null, unreferenced);
  await stack.sql(`UPDATE IDP_WEBHOOK_TARGET SET DISABLED_AT=${seconds() - 40 * day}
    WHERE ID IN (${literal(target.id)},${literal(unreferenced.id)})`);
  await expect.poll(() => stack.sql(`SELECT STATE FROM IDP_WEBHOOK_DELIVERY WHERE ID=${literal(pending[0].delivery)}`),
    { timeout: 20_000, intervals: [500, 1000] }).toBe('EXPIRED');
  await expect.poll(() => stack.sql(`SELECT count(*) FROM IDP_INTEGRATION_EVENT WHERE ID=${literal(terminal[0].id)}`),
    { timeout: 20_000 }).toBe('0');
  expect(await stack.sql(`SELECT STATE FROM IDP_WEBHOOK_DELIVERY WHERE ID=${literal(live[0].delivery)}`)).toBe('LEASED');
  expect(await stack.sql(`SELECT count(*) FROM IDP_INTEGRATION_EVENT WHERE ID=${literal(live[0].id)}`)).toBe('1');
  await expect.poll(() => stack.sql(`SELECT count(*) FROM IDP_WEBHOOK_TARGET WHERE ID=${literal(unreferenced.id)}`),
    { timeout: 20_000 }).toBe('0');
  expect(await stack.sql(`SELECT count(*) FROM IDP_WEBHOOK_TARGET WHERE ID=${literal(target.id)}`)).toBe('1');
  const snapshot = await f.call(`${scope(f)}/outbox`);
  expect(snapshot.expired).toBe(1); expect(snapshot.leased).toBe(1);
  expect(snapshot.oldestOutstandingAgeSeconds).toBeGreaterThanOrEqual(40 * day);
  const foreign = await f.call(`${f.links}/organizations/${f.other.id}/integrations/outbox`);
  expect(foreign.expired).toBe(0); expect(foreign.leased).toBe(0);
});

test('owner activity shows the realm notification destination and filters organization scope', async ({ page, f }) => {
  const pageErrors = [];
  page.on('pageerror', error => pageErrors.push(error.message));
  const target = await hook(f);
  const link = await f.issue();
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Activity', exact: true }).click();
  const grid = page.getByRole('grid', { name: 'Setup activity', exact: true });
  await grid.getByRole('row').filter({ hasText: 'Link created' }).getByRole('button', { name: 'View event', exact: true }).click();
  const detail = page.getByRole('complementary', { name: 'Activity details', exact: true });
  await expect(detail).toContainText(f.realm);
  await expect(detail).toContainText(f.org.id);
  await expect(detail).toContainText(link.id);
  await detail.locator('summary').filter({ hasText: 'Notification delivery' }).click();
  await expect(detail).toContainText(target.url);
  await expect(detail).toContainText(target.id);
  const organization = page.getByRole('combobox', { name: 'Organization', exact: true });
  // Opening the delivery details scrolls the filters out of view. Return to the field as an owner would.
  await organization.click();
  await organization.fill(f.other.id);
  await page.getByRole('option').filter({ has: page.getByText(f.other.name, { exact: true }) }).click();
  await expect(page.getByText('No matching setup activity.', { exact: true })).toBeVisible();
  await expect(detail).not.toBeVisible();
  expect(pageErrors).toEqual([]);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
});
