import { test as productTest, expect } from '../support/fixtures.js';
import { startStack } from '../support/stack.js';
import { notificationPath, notificationState } from './notification.js';

const test = productTest.extend({
  stack: [async ({}, use) => {
    const stack = await startStack({ webhooks: true, database: 'mysql' });
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
});

test('native MySQL transactions serialize realm notification creation and replacement', { tag: '@server' }, async ({ f, stack }) => {
  const isolation = await stack.compose('exec', '-T', '-e', 'MYSQL_PWD=browser-root-fixture-only', 'mysql',
    'mysql', '-uroot', '-NBe', "SELECT DISTINCT v.VARIABLE_VALUE FROM performance_schema.variables_by_thread v JOIN performance_schema.threads t ON t.THREAD_ID=v.THREAD_ID WHERE t.PROCESSLIST_USER='keycloak' AND v.VARIABLE_NAME='transaction_isolation'");
  const levels = isolation.stdout.trim().split(/\s+/).filter(Boolean);
  expect(levels.length).toBeGreaterThan(0);
  console.log(JSON.stringify({ fixture: 'mysql-outbox-admission', observedKeycloakSessionIsolation: levels }));
  const endpoint = notificationPath(f);
  let previous = await notificationState(f);
  let url = 'http://127.0.0.1:8099/fast';
  const save = async () => {
    const response = await fetch(f.base + endpoint, { method: 'PUT', signal: AbortSignal.timeout(15_000), headers: {
      Authorization: `Bearer ${f.token}`, 'Content-Type': 'application/json',
    }, body: JSON.stringify({ expectedId: previous.id, expectedRevision: previous.revision, url }) });
    await response.arrayBuffer(); return response.status;
  };
  const statuses = await Promise.all(Array.from({ length: 12 }, save));
  expect(statuses.filter(status => status === 200)).toHaveLength(1);
  expect(statuses.filter(status => status === 412)).toHaveLength(11);
  previous = await notificationState(f); url = 'http://127.0.0.1:8099/slow';
  const replaced = await Promise.all(Array.from({ length: 6 }, save));
  expect(replaced.filter(status => status === 200)).toHaveLength(1);
  expect(replaced.filter(status => status === 412)).toHaveLength(5);
  const current = await notificationState(f);
  expect(current.id).not.toBe(previous.id); expect(current.url).toBe(url);
});
