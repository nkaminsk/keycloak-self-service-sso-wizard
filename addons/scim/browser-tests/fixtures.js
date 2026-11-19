import { test as productTest, expect, Fixture, password } from '../../../browser-tests/support/fixtures.js';
import { startStack } from '../../../browser-tests/support/stack.js';
import { scimStackOptions } from './stack-options.js';
export { expect, password };
export const test = productTest.extend({
 stack: [async ({}, use, workerInfo) => {
  const { mode, database } = workerInfo.project.metadata;
  const stack = await startStack(scimStackOptions(workerInfo.project.metadata));
  stack.mode = mode; stack.database = database;
  stack.sql = async statement => (await stack.compose('exec', '-T', database === 'mysql' ? 'mysql' : 'postgres',
   ...(database === 'mysql' ? ['mysql', '-u', 'keycloak', '-pbrowser-fixture-only', '-D', 'keycloak', '-N', '-B', '-e', statement]
    : ['psql', '-U', 'keycloak', '-d', 'keycloak', '-At', '-v', 'ON_ERROR_STOP=1', '-c', statement]))).stdout.trim();
  try { await use(stack); } finally { await stack.stop(); }
 }, { scope: 'worker', timeout: 600_000 }],
 f: async ({ stack }, use) => {
  const f = new Fixture(stack);
  try { await initializeScimFixture(f, stack); await use(f); }
  finally { if (f.token) await f.dispose(); }
 },
});
export async function initializeScimFixture(f, stack) {
 await f.init({ setupProfiles: stack.mode !== 'addon' });
 f.scimApi = `/admin/realms/${f.realm}/scim-provisioning`;
 f.scimBase = `${f.base}/realms/${f.realm}/scim-provisioning/connections`;
}
export const seconds = () => Math.floor(Date.now() / 1000);
export const endpoint = (f, org = f.org.id) => `${f.scimApi}/organizations/${org}/connections`;
export async function connection(f, { org = f.org.id, ...options } = {}) {
 return f.call(endpoint(f, org), { method: 'POST', status: 201, data: { organizationId: org,
  externalIdIsBrokerSubject: false, usersAllowed: true, groupsAllowed: true, ...options } });
}
export const activate = (f, row) => f.call(`${endpoint(f, row.organizationId)}/${row.id}/activate`, { method: 'POST', data: { expectedVersion: row.version } });
export const credential = (f, row) => f.call(`${endpoint(f, row.organizationId)}/${row.id}/credentials`, { method: 'POST', status: 201, data: { expiresAt: seconds() + 86400 } });
export async function scim(f, row, secret, path = '/ServiceProviderConfig', { method = 'GET', data, headers = {} } = {}) {
 const response = await fetch(`${f.scimBase}/${row.id}/scim/v2${path}`, { method, signal: AbortSignal.timeout(25_000), headers: {
  Authorization: `Bearer ${secret}`, 'Content-Type': 'application/scim+json', ...headers,
 }, body: data === undefined ? undefined : JSON.stringify(data) });
 const text = await response.text(); return { status: response.status, body: text ? JSON.parse(text) : null,
  etag: response.headers.get('etag'), retryAfter: response.headers.get('retry-after') };
}
export function literal(value) { if (!/^[a-zA-Z0-9-]+$/.test(value)) throw new Error('Unexpected disposable fixture identifier'); return `'${value}'`; }
