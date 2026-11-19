import { randomUUID } from 'node:crypto';
import { test, expect, password, endpoint, connection, activate, credential, scim, seconds, literal } from './fixtures.js';
import { login } from '../../../browser-tests/support/ui.js';
const userBody = username => ({ schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: username,
 externalId: `employee-${randomUUID()}`, active: true, name: { givenName: 'Provisioned', familyName: 'Fixture' },
 emails: [{ value: `${username}@acme.example`, primary: true }] });
const nativeBase = f => `/admin/realms/${f.realm}`;
async function nativeUser(f, username) { return (await f.call(`${nativeBase(f)}/users?username=${encodeURIComponent(username)}&exact=true`))[0]; }
async function createUser(f, row, secret, username = `scim-${randomUUID()}`) {
 const body = userBody(username); const result = await scim(f, row, secret, '/Users', { method: 'POST', data: body });
 expect(result.status).toBe(201); return { body, result, native: await nativeUser(f, username) };
}
async function disableStep(f, row, status = 200) {
 return f.call(`${endpoint(f)}/${row.id}/disable`, { method: 'POST', status, data: { expectedVersion: row.version } });
}
async function finishDisable(f, row) {
 let current = await disableStep(f, row);
 for (let step = 0; current.state === 'DISABLING' && step < 10; step++) current = await disableStep(f, current);
 expect(current.state).toBe('DISABLED');
}
async function ownerToken(f, name, roles) {
 const user = await f.user(f.realm, name, `${name}@acme.example`);
 const client = (await f.call(`${nativeBase(f)}/clients?clientId=realm-management`))[0];
 const mappings = await Promise.all(roles.map(role => f.call(`${nativeBase(f)}/clients/${client.id}/roles/${role}`)));
 await f.call(`${nativeBase(f)}/users/${user.id}/role-mappings/clients/${client.id}`, { method: 'POST', status: 204, data: mappings });
 return f.loginToken(f.realm, name, password);
}
async function burst(f, url, count, { token = f.token, data, method = 'POST' } = {}) {
 return Promise.all(Array.from({ length: count }, async () => {
  const response = await fetch(f.base + url, { method, signal: AbortSignal.timeout(30_000), headers: {
   Authorization: `Bearer ${token}`, ...(data === undefined ? {} : { 'Content-Type': 'application/json' }),
  }, body: data === undefined ? undefined : JSON.stringify(data) });
  return { status: response.status, body: await response.json(), retry: response.headers.get('retry-after'), cache: response.headers.get('cache-control') };
 }));
}

test('native installation isolates add-on and SSO routes and schemas', { tag: '@server' }, async ({ f, stack }) => {
 const tables = (await stack.sql(`SELECT lower(table_name) FROM information_schema.tables WHERE table_schema=${stack.database === 'mysql' ? 'database()' : "'public'"}`)).split(/\r?\n/);
 if (stack.mode === 'core') {
  await f.call(`${f.scimApi}/access`, { status: 404 });
  expect((await fetch(`${f.scimBase}/${randomUUID()}/scim/v2/ServiceProviderConfig`)).status).toBe(404);
  expect(tables.filter(name => name.startsWith('idp_provision_') || name.startsWith('scim_provision_'))).toEqual([]);
  await f.call(`${f.links}/access`);
 } else {
  expect(tables).toEqual(expect.arrayContaining(['idp_provision_connection', 'idp_provision_credential', 'idp_provision_resource', 'scim_provision_rate_limit']));
  expect(await f.call(`${f.scimApi}/access`)).toMatchObject({ organizationsAvailable: true });
  if (stack.mode === 'addon') {
   expect(tables.filter(name => name.startsWith('idp_setup_') || name === 'identity_provider_setup_link')).toEqual([]);
   await f.call(`${f.links}/access`, { status: 404 });
   expect((await fetch(`${f.wizard}/admin`)).status).toBe(404);
  } else {
   await f.call(`${f.links}/access`);
   await f.call(`${f.links}/provisioning/organizations/${f.org.id}/connections`, { status: 404 });
   expect((await fetch(`${f.wizard}/provisioning/${randomUUID()}/scim/v2/ServiceProviderConfig`)).status).toBe(404);
  }
 }
});

test('native owner requires each realm/user authority and rejects the core delegate before body parsing', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const realmOnly = await ownerToken(f, 'realm-only', ['manage-realm']);
 const usersOnly = await ownerToken(f, 'users-only', ['manage-users']);
 const nativeOwner = await ownerToken(f, 'native-owner', ['manage-realm', 'manage-users']);
 for (const token of [realmOnly, usersOnly, f.delegatedToken]) {
  for (const path of [`${f.scimApi}/access`, `${f.scimApi}/organizations`, `${f.scimApi}/organizations/${f.org.id}/providers`, endpoint(f)])
   await f.call(path, { token, status: 403 });
  const denied = await fetch(f.base + endpoint(f), { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: '{malformed-json' });
  expect(denied.status).toBe(403); expect((await denied.json()).error).toBe('access_denied');
 }
 await f.call(endpoint(f), { token: nativeOwner });
 expect(await f.call(`${f.scimApi}/organizations`)).toEqual(expect.arrayContaining([expect.objectContaining({ id: f.org.id })]));
 await f.call(`${f.scimApi}/organizations/${randomUUID()}/providers`, { status: 404 });
});

test('native owner callback supports master and realm owners through the native client root', async ({ browser, f, stack }, info) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 await ownerToken(f, 'callback-owner', ['manage-realm', 'manage-users']);
 for (const [realm, username, pass] of [['master', 'admin', 'browser-fixture-only'], [f.realm, 'callback-owner', password]]) {
  const context = await browser.newContext();
  try {
   const page = await context.newPage();
   const callback = `${f.base}/realms/${realm}/scim-provisioning/admin`;
   await page.goto(callback);
   await login(page, username, pass);
   await expect(page.getByRole('heading', { name: 'SCIM provisioning administration', exact: true })).toBeVisible();
   if (realm === 'master') await page.getByRole('combobox', { name: 'Realm', exact: true }).selectOption(f.realm);
   await expect(page.getByRole('combobox', { name: 'Connections for', exact: true })).toBeVisible();
   await expect(page.getByRole('region', { name: 'SCIM provisioning', exact: true })).toBeVisible();
   await expect(page).toHaveURL(callback);
   await test.info().attach(`native-${realm}-callback`, { body: JSON.stringify({ callback, relativePath: stack.path, image: stack.image }), contentType: 'application/json' });
  } finally { await context.close(); }
 }
 if (stack.path === '/auth' && info.project.use.browserName === 'chromium') {
  const clientPath = `${nativeBase(f)}/clients`;
  const client = (await f.call(`${clientPath}?clientId=security-admin-console`))[0];
  const original = await f.call(`${clientPath}/${client.id}`);
  const panelPath = `/realms/${f.realm}/scim-provisioning/admin`;
  const callback = f.base + panelPath;
  const nativeRedirects = original.redirectUris.filter(uri => !uri.endsWith(panelPath) && !uri.endsWith(panelPath + '/*'));

  // Changing a registered root needs an explicit redirect update in the native console.
  await f.call(`${clientPath}/${client.id}`, { method: 'PUT', status: 204, data: { ...original, rootUrl: '' } });
  expect((await fetch(callback)).status).toBe(409);
  for (const rootUrl of ['', new URL(f.base).origin, f.base]) {
   const redirect = rootUrl === f.base ? panelPath : stack.path + panelPath;
   const redirectUris = [...nativeRedirects, redirect, redirect + '/*'];
   await f.call(`${clientPath}/${client.id}`, { method: 'PUT', status: 204, data: { ...original, rootUrl, redirectUris } });
   expect((await f.call(`${clientPath}/${client.id}`)).rootUrl).toBe(rootUrl);
   const context = await browser.newContext();
   try {
    const page = await context.newPage();
    await page.goto(callback); await login(page, 'callback-owner', password);
    await expect(page.getByRole('region', { name: 'SCIM provisioning', exact: true })).toBeVisible();
    await expect(page).toHaveURL(callback);
    await info.attach(`native-root-${rootUrl === '' ? 'empty' : new URL(rootUrl).pathname === '/' ? 'origin' : 'prefix'}`, { body: JSON.stringify({ rootUrl, callback, image: stack.image }), contentType: 'application/json' });
   } finally { await context.close(); }
  }
  await f.call(`${clientPath}/${client.id}`, { method: 'PUT', status: 204, data: { ...original, rootUrl: `${f.base}/unrelated` } });
  const unsupported = await fetch(`${f.base}/realms/${f.realm}/scim-provisioning/admin`);
  expect(unsupported.status).toBe(409);
  expect(unsupported.headers.get('cache-control')).toBe('no-store');
  expect(await unsupported.text()).toMatch(/native security-admin-console root URL.*served SCIM administration path/);
  expect((await f.call(`${clientPath}/${client.id}`)).redirectUris).toEqual(original.redirectUris);
 }
});

test('native creation rejects groups without Users and retains valid scopes', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const rejected = await f.call(endpoint(f), { method: 'POST', status: 400, data: { organizationId: f.org.id, externalIdIsBrokerSubject: false, usersAllowed: false, groupsAllowed: true } });
 expect(rejected.error).toBe('users_required_for_groups');
 expect(rejected.errorDescription).toMatch(/Users.*group members.*owned by this connection/);
 expect(await f.call(endpoint(f))).toEqual([]);
 expect(await connection(f, { groupsAllowed: false })).toMatchObject({ usersAllowed: true, groupsAllowed: false, state: 'DRAFT' });
 expect(await connection(f)).toMatchObject({ usersAllowed: true, groupsAllowed: true, state: 'DRAFT' });
});

test('native role-bearing default group returns an actionable create conflict', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f));
 const { secret } = await credential(f, row);
 const previous = await createUser(f, row, secret);
 const admin = nativeBase(f);
 const name = 'Directory onboarding';
 await f.call(`${admin}/groups`, { method: 'POST', status: 201, data: { name } });
 const [group] = await f.call(`${admin}/groups?search=${encodeURIComponent(name)}&exact=true`);
 const role = await f.call(`${admin}/roles/offline_access`);
 await f.call(`${admin}/groups/${group.id}/role-mappings/realm`, { method: 'POST', status: 204, data: [role] });
 await f.call(`${admin}/default-groups/${group.id}`, { method: 'PUT', status: 204 });
 const body = userBody(`employee-${randomUUID()}`);
 const blocked = await scim(f, row, secret, '/Users', { method: 'POST', data: body });
 expect(blocked.status).toBe(409);
 expect(blocked.body.detail).toMatch(/realm default group.*roles/i);
 expect(await nativeUser(f, body.userName)).toBeUndefined();
 expect(await stack.sql(`SELECT COUNT(*) FROM IDP_PROVISION_RESOURCE WHERE CONNECTION_ID=${literal(row.id)}`)).toBe('1');
 const retried = await scim(f, row, secret, '/Users', { method: 'POST', data: previous.body });
 expect(retried.status).toBe(201);
 expect(retried.body.id).toBe(previous.result.body.id);
 await f.call(`${admin}/users/${previous.native.id}/groups/${group.id}`, { method: 'PUT', status: 204 });
 expect((await scim(f, row, secret, `/Users/${previous.result.body.id}`)).status).toBe(404);
 expect((await scim(f, row, secret, '/Users', { method: 'POST', data: previous.body })).status).toBe(403);
 await f.call(`${admin}/default-groups/${group.id}`, { method: 'DELETE', status: 204 });
 expect((await scim(f, row, secret, '/Users', { method: 'POST', data: body })).status).toBe(201);
});

test('native directory pages use exact identifiers and honor roles from another organization', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f));
 const { secret } = await credential(f, row);
 const find = (collection, filter, startIndex = 1) => scim(f, row, secret,
  `/${collection}?${new URLSearchParams({ filter, startIndex, count: 1 })}`);
 const byExternal = new Map();
 for (const externalId of ['Northstar', 'northstar', 'Northstar ']) {
  const body = { ...userBody(`reader-${randomUUID()}`), externalId };
  const result = await scim(f, row, secret, '/Users', { method: 'POST', data: body });
  expect(result.status, JSON.stringify({ externalId, result: result.body })).toBe(201);
  byExternal.set(externalId, result.body);
 }
 for (const [externalId, user] of byExternal) {
  const found = await find('Users', `externalId eq ${JSON.stringify(externalId)}`);
  expect(found.body).toMatchObject({ totalResults: 1, Resources: [{ id: user.id }] });
 }
 const user = byExternal.get('Northstar');
 expect((await find('Users', `id eq "${user.id.toUpperCase()}"`)).body.totalResults).toBe(0);
 expect((await find('Users', `id eq "${user.id} "`)).body.totalResults).toBe(0);
 expect((await scim(f, row, secret, `/Users/${user.id.toUpperCase()}`)).status).toBe(404);
 const team = await scim(f, row, secret, '/Groups', { method: 'POST', data: {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: 'Directory readers',
  members: [{ value: user.id }],
 } });
 expect(team.status).toBe(201);
 const local = await nativeUser(f, user.userName);
 const other = `${nativeBase(f)}/organizations/${f.other.id}`;
 await f.call(`${other}/members`, { method: 'POST', status: 201, data: local.id });
 await f.call(`${other}/groups`, { method: 'POST', status: 201, data: { name: 'Document coordinators' } });
 const [foreign] = await f.call(`${other}/groups`);
 await f.call(`${other}/groups/${foreign.id}/members/${local.id}`, { method: 'PUT', status: 204 });
 expect((await scim(f, row, secret, `/Users/${user.id}`)).status).toBe(200);
 const role = await f.call(`${nativeBase(f)}/roles/offline_access`);
 await stack.sql(`INSERT INTO GROUP_ROLE_MAPPING (GROUP_ID, ROLE_ID) VALUES (${literal(foreign.id)},${literal(role.id)})`);
 await f.call(`${nativeBase(f)}/clear-realm-cache`, { method: 'POST', status: 204 });
 await f.call(`${nativeBase(f)}/clear-user-cache`, { method: 'POST', status: 204 });
 async function hidden() {
  for (const [collection, id] of [['Users', user.id], ['Groups', team.body.id]]) {
   expect((await scim(f, row, secret, `/${collection}/${id}`)).status).toBe(404);
   const page = await find(collection, `id eq "${id}"`);
   expect(page.status).toBe(200);
   expect(page.body).toMatchObject({ totalResults: 0, Resources: [] });
  }
 }
 await hidden();
 if (stack.database === 'mysql') {
  // Put the user below a role-bearing ancestor outside the connection's organization.
  let parent = foreign.id;
  for (let depth = 0; depth < 9; depth++) {
   const child = randomUUID();
   await stack.sql(`INSERT INTO KEYCLOAK_GROUP (ID,NAME,REALM_ID,PARENT_GROUP,TYPE,ORG_ID)
    SELECT ${literal(child)},'Subgroup',REALM_ID,ID,TYPE,ORG_ID FROM KEYCLOAK_GROUP WHERE ID=${literal(parent)}`);
   parent = child;
  }
  await stack.sql(`UPDATE USER_GROUP_MEMBERSHIP SET GROUP_ID=${literal(parent)}
   WHERE USER_ID=${literal(local.id)} AND GROUP_ID=${literal(foreign.id)}`);
  await f.call(`${nativeBase(f)}/clear-user-cache`, { method: 'POST', status: 204 });
  await hidden();
  await stack.sql(`DELETE FROM GROUP_ROLE_MAPPING WHERE GROUP_ID=${literal(foreign.id)} AND ROLE_ID=${literal(role.id)}`);
  await f.call(`${nativeBase(f)}/clear-realm-cache`, { method: 'POST', status: 204 });
  await f.call(`${nativeBase(f)}/clear-user-cache`, { method: 'POST', status: 204 });
  expect((await find('Users', `id eq "${user.id}"`)).body)
   .toMatchObject({ totalResults: 1, Resources: [{ id: user.id }] });
  expect((await find('Groups', `id eq "${team.body.id}"`)).body)
   .toMatchObject({ totalResults: 1, Resources: [{ id: team.body.id, members: [{ value: user.id }] }] });
  // A deep branch must not turn an unrelated connection-scoped page into one SELECT per user.
  const realmId = literal((await f.call(nativeBase(f))).id);
  const tag = randomUUID().slice(0, 8);
  await stack.sql(`BEGIN;
   CREATE TEMPORARY TABLE deep_directory_users AS WITH RECURSIVE seq(i) AS
      (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<384)
      SELECT concat('${tag}-user-',lpad(i,4,'0')) uid,concat('${tag}-scim-',lpad(i,4,'0')) sid FROM seq;
   INSERT INTO USER_ENTITY (ID,USERNAME,REALM_ID,ENABLED,EMAIL_VERIFIED,NOT_BEFORE)
      SELECT uid,uid,${realmId},true,false,0 FROM deep_directory_users;
   INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
      SELECT uid,o.GROUP_ID,'UNMANAGED' FROM deep_directory_users,ORG o WHERE o.ID=${literal(f.org.id)};
   INSERT INTO IDP_PROVISION_RESOURCE (ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED)
      SELECT sid,${realmId},${literal(row.id)},'USER',uid,uid,SHA2(concat('external:',uid),256),true,true FROM deep_directory_users;
   COMMIT;`);
  await f.call(`${nativeBase(f)}/clear-user-cache`, { method: 'POST', status: 204 });
  const selectCount = async () => Number((await stack.sql("SHOW GLOBAL STATUS LIKE 'Com_select'")).split(/\s+/)[1]);
  const before = await selectCount();
  const began = performance.now();
  const page = await find('Users', `userName sw "${tag}-user-"`, 300);
  const elapsedMs = Math.round(performance.now() - began);
  const selects = await selectCount() - before;
  expect(page.body).toMatchObject({ totalResults: 384, startIndex: 300, Resources: [{ id: `${tag}-scim-0300` }] });
  console.log(`MySQL deep hierarchy: 384 visible users, page 300, ${selects} SELECTs in ${elapsedMs} ms`);
  // Allows normal Keycloak authorization and timer queries on this test's private database.
  expect(selects).toBeLessThan(128);

  // A fixed number of queries must not hide a scan of unrelated groups elsewhere in the realm.
  const rowReads = async () => (await stack.sql("SHOW GLOBAL STATUS WHERE Variable_name IN ('Handler_read_key','Handler_read_next','Handler_read_rnd_next')"))
   .trim().split(/\r?\n/).reduce((sum, line) => sum + Number(line.split(/\s+/)[1]), 0);
  async function readsForLookups() {
   const prior = await rowReads();
   for (const id of [`${tag}-scim-0300`, user.id]) {
    const match = await find('Users', `id eq "${id}"`);
    expect(match.body).toMatchObject({ totalResults: 1, Resources: [{ id }] });
   }
   return await rowReads() - prior;
  }
  const beforeGrowth = await readsForLookups();
  await stack.sql(`INSERT INTO KEYCLOAK_GROUP (ID,NAME,REALM_ID,PARENT_GROUP,TYPE,ORG_ID)
   WITH RECURSIVE seq(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM seq WHERE i<63)
   SELECT concat('${tag}-other-',a.i,'-',b.i),concat('Department ',a.i,'-',b.i),g.REALM_ID,g.ID,g.TYPE,g.ORG_ID
   FROM seq a JOIN seq b ON b.i<32 JOIN KEYCLOAK_GROUP g ON g.ID=${literal(foreign.id)}`);
  const afterGrowth = await readsForLookups();
  console.log(`MySQL shallow and nested user lookups: ${beforeGrowth} row reads before adding 2048 unrelated groups, ${afterGrowth} after`);
  expect(afterGrowth).toBeLessThan(beforeGrowth + 1024);
 }
});

test('native directory pages keep count and projected members consistent during administrator edits', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.database !== 'postgres' || stack.mode === 'core', 'PostgreSQL READ COMMITTED fixture');
 const row = await activate(f, await connection(f));
 const { secret } = await credential(f, row);
 const user = await createUser(f, row, secret);
 const group = await scim(f, row, secret, '/Groups', { method: 'POST', data: {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: 'Partner onboarding',
  members: [{ value: user.result.body.id }],
 } });
 expect(group.status).toBe(201);
 const native = literal(user.native.id);
 // Each commit changes the user's directory visibility and that of the group that projects them.
 const churn = stack.sql(`DO $$ BEGIN FOR i IN 1..80 LOOP
  UPDATE USER_ENTITY SET FEDERATION_LINK=CASE WHEN i%2=0 THEN NULL ELSE 'fixture-directory' END WHERE ID=${native};
  COMMIT; PERFORM pg_sleep(0.04);
 END LOOP; END $$;`);
 const observed = new Set();
 try {
  for (let i = 0; i < 20; i++) {
   for (const [collection, id] of [['Users',user.result.body.id],['Groups',group.body.id]]) {
    const filter = `id eq "${id}"`;
    const response = await scim(f, row, secret, `/${collection}?${new URLSearchParams({ filter, count: 1 })}`);
    expect(response.status).toBe(200);
    const page = response.body;
    expect(page.Resources.length).toBe(page.totalResults);
    if (page.totalResults) {
     expect(page.Resources[0].id).toBe(id);
     if (collection === 'Groups') expect(page.Resources[0].members.map(member => member.value)).toEqual([user.result.body.id]);
    }
    observed.add(page.totalResults);
   }
  }
 } finally { await churn; }
 expect([...observed].sort()).toEqual([0,1]);
});

test('native directory pages allow another connection to write while a reader holds its lifecycle fence', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.database !== 'postgres' || stack.mode === 'core', 'PostgreSQL lock observation fixture');
 const first = await activate(f, await connection(f));
 const second = await activate(f, await connection(f));
 const a = await credential(f, first);
 const b = await credential(f, second);
 const user = await createUser(f, first, a.secret);
 const name = literal(`read-fence-${randomUUID()}`);
 const blocker = stack.sql(`SET application_name=${name}; BEGIN; SELECT id FROM USER_ENTITY
  WHERE id=${literal(user.native.id)} FOR UPDATE; SELECT pg_sleep(30); ROLLBACK`).catch(error => {
  if (!String(error.stderr).includes('canceling statement due to user request')) throw error;
 });
 let paused;
 try {
  await expect.poll(() => stack.sql(`SELECT count(*) FROM pg_stat_activity WHERE application_name=${name} AND wait_event='PgSleep'`)).toBe('1');
  paused = scim(f, first, a.secret, `/Users/${user.result.body.id}`);
  const blocked = () => stack.sql(`SELECT count(*) FROM pg_stat_activity reader,pg_stat_activity holder
    WHERE holder.application_name=${name} AND holder.pid=ANY(pg_blocking_pids(reader.pid))`);
  await expect.poll(blocked).toBe('1');
  for (const [table,id] of [['ORG',f.org.id],['IDP_PROVISION_CONNECTION',first.id]]) {
   await expect(stack.sql(`SELECT id FROM ${table} WHERE id=${literal(id)} FOR UPDATE NOWAIT`))
    .rejects.toThrow(/could not obtain lock/);
  }
  const [read, write] = await Promise.all([
   scim(f, first, a.secret, '/Users?count=0'),
   scim(f, second, b.secret, '/Users', { method: 'POST', data: userBody(`coordinator-${randomUUID()}`) }),
  ]);
  expect(read.status).toBe(200);
  expect(write.status).toBe(201);
  expect(await blocked()).toBe('1');
 } finally {
  await stack.sql(`SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE application_name=${name}`);
  await blocker;
  if (paused) expect((await paused).status).toBe(200);
 }
});

test('native directory pages more than a thousand visible users and populated groups', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f)); const { secret } = await credential(f, row);
 const realm = literal((await f.call(nativeBase(f))).id);
 const org = literal(f.org.id); const conn = literal(row.id);
 const prefix = literal(randomUUID().slice(0, 8));
 const mysql = stack.database === 'mysql';
 const sequence = mysql
  ? 'WITH RECURSIVE tens(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM tens WHERE i<100) SELECT tens.i*10+ones.i+1 AS i FROM tens JOIN tens ones ON ones.i<10 WHERE tens.i*10+ones.i<1005'
  : 'SELECT generate_series(1,1005) AS i';
 const label = `lpad(cast(i as ${mysql ? 'char' : 'text'}),4,'0')`;
 // Seed local records in one transaction. Refresh the planner statistics just as a growing directory would.
 await stack.sql(`BEGIN;
  CREATE TEMPORARY TABLE directory_fixture AS SELECT i, ${label} AS label,
   concat(${prefix},'-u-',${label}) AS uid,concat(${prefix},'-g-',${label}) AS gid FROM (${sequence}) numbers;
  INSERT INTO USER_ENTITY (ID,USERNAME,REALM_ID,ENABLED,EMAIL_VERIFIED,NOT_BEFORE)
   SELECT uid,concat('employee-',label),${realm},true,false,0 FROM directory_fixture;
  INSERT INTO KEYCLOAK_GROUP (ID,NAME,REALM_ID,PARENT_GROUP,TYPE,ORG_ID)
   SELECT gid,concat('Team ',label),${realm},o.GROUP_ID,1,${org} FROM directory_fixture,ORG o WHERE o.ID=${org};
  ${mysql ? `UPDATE KEYCLOAK_GROUP g JOIN directory_fixture d ON d.gid=g.ID
    SET g.PARENT_GROUP=concat(${prefix},'-g-',lpad(d.i-1,4,'0')) WHERE d.i BETWEEN 2 AND 12;` : ''}
  INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
   SELECT uid,o.GROUP_ID,'UNMANAGED' FROM directory_fixture,ORG o WHERE o.ID=${org} AND i<>502;
  INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
   SELECT uid,gid,'UNMANAGED' FROM directory_fixture;
  INSERT INTO IDP_PROVISION_RESOURCE (ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED)
   SELECT concat(uid,'-scim'),${realm},${conn},'USER',uid,label,uid,true,true FROM directory_fixture;
  INSERT INTO IDP_PROVISION_RESOURCE (ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED)
   SELECT concat(gid,'-scim'),${realm},${conn},'GROUP',gid,label,gid,true,false FROM directory_fixture;
  COMMIT;
  ${['USER_ENTITY','KEYCLOAK_GROUP','USER_GROUP_MEMBERSHIP','IDP_PROVISION_RESOURCE'].map(table => `ANALYZE ${mysql ? 'TABLE ' : ''}${table};`).join(' ')}`);
 for (const [collection, filter] of [['Users','userName sw "employee-"'], ['Groups','displayName sw "Team "']]) {
  for (const [start, count, expected] of [[1,2,['0001','0002']],[501,2,['0501','0503']],[1003,5,['1004','1005']],[1010,5,[]],[1,0,[]]]) {
   const result = await test.step(`${collection} startIndex=${start} count=${count}`, () =>
    scim(f,row,secret,`/${collection}?${new URLSearchParams({ filter, startIndex: start, count })}`));
   expect(result.status).toBe(200);
   expect(result.body).toMatchObject({ totalResults: 1004, startIndex: start, itemsPerPage: expected.length });
   expect(result.body.Resources.map(resource => resource.externalId)).toEqual(expected);
   if (collection === 'Groups') for (const group of result.body.Resources)
    expect(group.members.map(member => member.value)).toEqual([group.id.replace('-g-', '-u-')]);
  }
 }
 const lastGroup = `concat(${prefix},'-g-1005')`;
 await stack.sql(`UPDATE KEYCLOAK_GROUP SET PARENT_GROUP=concat(${prefix},'-g-1004') WHERE ID=${lastGroup}`);
 const last = new URLSearchParams({ filter: 'displayName eq "Team 1005"', count: '1' });
 const nested = await scim(f,row,secret,`/Groups?${last}`);
 expect(nested.status).toBe(200);expect(nested.body.totalResults).toBe(1);
 expect(nested.body.Resources[0].members).toHaveLength(1);
 // A native administrator can enlarge a group beyond the directory's per-group member limit.
 await stack.sql(`INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
  SELECT ID,${lastGroup},'UNMANAGED' FROM USER_ENTITY WHERE REALM_ID=${realm} AND USERNAME BETWEEN 'employee-0001' AND 'employee-1001'`);
 expect((await scim(f,row,secret,'/Groups?count=0')).status).toBe(400);
 const first = new URLSearchParams({ filter: 'displayName eq "Team 0001"', count: '1' });
 const narrow = await scim(f,row,secret,`/Groups?${first}`);
 expect(narrow.status).toBe(200);expect(narrow.body.totalResults).toBe(1);

 if (mysql) {
  // With the organization root at depth 1, team 0255 is the last allowed level.
  await stack.sql(`UPDATE KEYCLOAK_GROUP SET PARENT_GROUP=concat(${prefix},'-g-',lpad(cast(right(ID,4) AS unsigned)-1,4,'0'))
   WHERE REALM_ID=${realm} AND ID BETWEEN concat(${prefix},'-g-0002') AND concat(${prefix},'-g-0256')`);
  for (const [label, total] of [['0255', 1], ['0256', 0]]) {
   for (const [collection, filter] of [['Users', `userName eq "employee-${label}"`], ['Groups', `displayName eq "Team ${label}"`]]) {
    const result = await scim(f,row,secret,`/${collection}?${new URLSearchParams({ filter, count: 1 })}`);
    expect(result.status).toBe(200);
    expect(result.body.totalResults).toBe(total);
    expect(result.body.Resources.map(resource => resource.externalId)).toEqual(total ? [label] : []);
   }
  }
 }
});

test('native disabled organizations deny provisioning while retaining ownership and global accounts', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f)); const revealed = await credential(f, row);
 const created = await createUser(f, row, revealed.secret);
 const organization = await f.call(`${nativeBase(f)}/organizations/${f.org.id}`);
 await f.call(`${nativeBase(f)}/organizations/${f.org.id}`, { method: 'PUT', status: 204, data: { ...organization, enabled: false } });
 expect((await f.call(`${f.scimApi}/organizations`)).map(value => value.id)).not.toContain(f.org.id);
 await f.call(endpoint(f), { status: 404 });
 expect((await scim(f, row, revealed.secret)).status).toBe(401);
 expect((await scim(f, row, revealed.secret, '/Users')).status).toBe(401);
 expect(await stack.sql(`SELECT count(*) FROM IDP_PROVISION_RESOURCE WHERE CONNECTION_ID=${literal(row.id)}`)).toBe('1');
 expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
});

test('native OAuth requires the exact audience, bound service-account subject and current client', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const clientName = `scim-oauth-${randomUUID()}`; const secret = 'disposable-scim-oauth-only';
 const client = await f.client(f.realm, { clientId: clientName, protocol: 'openid-connect', enabled: true,
  publicClient: false, serviceAccountsEnabled: true, secret, standardFlowEnabled: false });
 await f.call(`${nativeBase(f)}/clients/${client.id}/service-account-user`);
 const row = await connection(f, { clientInternalId: client.id });
 const token = async () => {
  const response = await fetch(`${f.base}/realms/${f.realm}/protocol/openid-connect/token`, { method: 'POST',
   headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientName, client_secret: secret }) });
  expect(response.status).toBe(200); return (await response.json()).access_token;
 };
 const noAudience = await token(); expect((await scim(f, row, noAudience)).status).toBe(401);
 await f.call(`${nativeBase(f)}/clients/${client.id}/protocol-mappers/models`, { method: 'POST', status: 201, data: {
  name: 'SCIM exact connection audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
  config: { 'included.custom.audience': `${f.scimBase}/${row.id}/scim/v2`, 'access.token.claim': 'true', 'id.token.claim': 'false' },
 } });
 const bearer = await token(); expect((await scim(f, row, bearer)).status).toBe(200);
 expect((await scim(f, row, bearer, '/Users')).status).toBe(401);
 await activate(f, row); const created = await createUser(f, row, bearer);
 expect((await scim(f, row, f.token, '/Users')).status).toBe(401);
 expect((await scim(f, row, noAudience, '/Users')).status).toBe(401);
 const foreign = await connection(f, { org: f.other.id });
 expect((await scim(f, foreign, bearer, '/Users')).status).toBe(401);
 const current = await f.call(`${nativeBase(f)}/clients/${client.id}`);
 await f.call(`${nativeBase(f)}/clients/${client.id}`, { method: 'PUT', status: 204, data: { ...current, enabled: false } });
 expect((await scim(f, row, bearer, `/Users/${created.result.body.id}`)).status).toBe(401);
 expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
});

test('SCIM PUT accepts the resource URL for users and groups and honors If-Match', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f));
 const { secret } = await credential(f, row);
 const user = await createUser(f, row, secret);
 const groupBody = { schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: 'Onboarding', externalId: randomUUID() };
 const group = await scim(f, row, secret, '/Groups', { method: 'POST', data: groupBody });
 expect(group.status).toBe(201);
 for (const [collection, created, replacement] of [
   ['Users', user.result, { ...user.body, name: { ...user.body.name, givenName: 'Updated' } }],
   ['Groups', group, { ...groupBody, displayName: 'Updated onboarding' }],
 ]) {
   const path = `/${collection}/${created.body.id}`;
   const headers = { 'If-Match': created.etag };
   expect((await scim(f, row, secret, path, { method: 'PUT', headers, data: { ...replacement, id: randomUUID() } })).status).toBe(400);
   const saved = await scim(f, row, secret, path, { method: 'PUT', headers, data: replacement });
   expect(saved.status).toBe(200);
   expect(saved.body.id).toBe(created.body.id);
   expect(saved.etag).toBeTruthy();
   expect(saved.etag).not.toBe(created.etag);
   expect((await scim(f, row, secret, path, { method: 'PUT', headers, data: replacement })).status).toBe(412);
   const reloaded = await scim(f, row, secret, path);
   if (collection === 'Users') expect(reloaded.body.name.givenName).toBe('Updated');
   else expect(reloaded.body.displayName).toBe('Updated onboarding');
 }
});

test('native scoped SCIM lifecycle enforces opaque ownership, conditional writes and account preservation', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 await f.call(nativeBase(f), { method: 'PUT', status: 204, data: { adminEventsEnabled: true, adminEventsDetailsEnabled: true } });
 const row = await connection(f); const revealed = await credential(f, row);
 const metadata = await f.call(`${endpoint(f)}/${row.id}/credentials`);
 expect(JSON.stringify(metadata)).not.toContain(revealed.secret); expect(metadata[0]).not.toHaveProperty('secretHash');
 expect((await scim(f, row, revealed.secret)).status).toBe(200);
 expect((await scim(f, row, revealed.secret, '/Users')).status).toBe(401);
 await activate(f, row); const created = await createUser(f, row, revealed.secret);
 expect(created.native.id).not.toBe(created.result.body.id); expect(created.result.etag).toBeTruthy();
 const retry = await scim(f, row, revealed.secret, '/Users', { method: 'POST', data: created.body });
 expect(retry.status).toBe(201); expect(retry.body.id).toBe(created.result.body.id);
 const search = await scim(f, row, revealed.secret, '/Users/.search', { method: 'POST', data: {
  schemas: ['urn:ietf:params:scim:api:messages:2.0:SearchRequest'], filter: `externalId eq "${created.body.externalId}"`, count: 1, startIndex: 1,
 } });
 expect(search.status).toBe(200); expect(search.body.totalResults).toBe(1);
 const group = await scim(f, row, revealed.secret, '/Groups', { method: 'POST', data: {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: 'Owned fixture group', externalId: randomUUID(), members: [{ value: created.result.body.id, type: 'User' }],
 } }); expect(group.status).toBe(201);
 const patch = { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations: [{ op: 'replace', path: 'active', value: false }] };
 const suspended = await scim(f, row, revealed.secret, `/Users/${created.result.body.id}`, { method: 'PATCH', headers: { 'If-Match': created.result.etag }, data: patch });
 expect(suspended.status).toBe(200); expect(suspended.body.active).toBe(false);
 expect((await scim(f, row, revealed.secret, `/Users/${created.result.body.id}`, { method: 'PATCH', headers: { 'If-Match': created.result.etag }, data: patch })).status).toBe(412);
 expect((await scim(f, row, revealed.secret, `/Groups/${group.body.id}`)).body.members).toEqual([]);
 expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
 const foreign = await connection(f, { org: f.other.id });
 expect((await scim(f, foreign, revealed.secret, `/Users/${created.result.body.id}`)).status).toBe(401);
 await f.call(`${endpoint(f, f.other.id)}/${row.id}`, { status: 404 });
 expect((await scim(f, row, revealed.secret, `/Users/${created.result.body.id}`, { method: 'DELETE' })).status).toBe(204);
 await f.call(`${endpoint(f)}/${row.id}/credentials/${revealed.id}`, { method: 'DELETE', status: 204 });
 expect((await scim(f, row, revealed.secret)).status).toBe(401);
 expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
 const events = await f.call(`${nativeBase(f)}/admin-events?max=100`);
 const ownedEvents = events.filter(event => event.resourcePath?.startsWith('scim-provisioning/'));
 expect(ownedEvents.length).toBeGreaterThan(0); expect(JSON.stringify(ownedEvents)).not.toContain(revealed.secret);
 for (const path of ['/directory', '/directory/removed', '/directory/removed/sync']) await f.call(`${f.scimApi}${path}`, { status: 404 });
});

test('native disable preserves foreign membership and roles, fences credentials and resumes after reconciliation', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f)); const revealed = await credential(f, row);
 const created = await createUser(f, row, revealed.secret);
 const groupName = `Owned ${randomUUID()}`;
 const group = await scim(f, row, revealed.secret, '/Groups', { method: 'POST', data: { schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: groupName, externalId: randomUUID(), members: [{ value: created.result.body.id }] } });
 expect(group.status).toBe(201);
 await f.call(`${nativeBase(f)}/organizations/${f.other.id}/members`, { method: 'POST', status: 201, data: created.native.id });
 const role = await f.call(`${nativeBase(f)}/roles/offline_access`);
 await f.call(`${nativeBase(f)}/users/${created.native.id}/role-mappings/realm`, { method: 'POST', status: 204, data: [role] });
 const nativeGroup = (await f.call(`${nativeBase(f)}/organizations/${f.org.id}/groups`)).find(value => value.name === groupName);
 await finishDisable(f, row);
 expect((await f.call(`${nativeBase(f)}/organizations/${f.org.id}/members`)).map(value => value.id)).not.toContain(created.native.id);
 expect((await f.call(`${nativeBase(f)}/organizations/${f.other.id}/members`)).map(value => value.id)).toContain(created.native.id);
 expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
 expect((await f.call(`${nativeBase(f)}/users/${created.native.id}/role-mappings/realm`)).map(value => value.name)).toContain('offline_access');
 expect(await f.call(`${nativeBase(f)}/organizations/${f.org.id}/groups/${nativeGroup.id}/members`)).toEqual([]);
 expect((await scim(f, row, revealed.secret, '/Users')).status).toBe(401);
 const drift = await activate(f, await connection(f)); const driftSecret = await credential(f, drift); const driftUser = await createUser(f, drift, driftSecret.secret);
 const foreignName = `Native retained ${randomUUID()}`;
 await f.call(`${nativeBase(f)}/organizations/${f.org.id}/groups`, { method: 'POST', status: 201, data: { name: foreignName } });
 const foreignGroup = (await f.call(`${nativeBase(f)}/organizations/${f.org.id}/groups`)).find(value => value.name === foreignName);
 const membership = `${nativeBase(f)}/organizations/${f.org.id}/groups/${foreignGroup.id}/members/${driftUser.native.id}`;
 await f.call(membership, { method: 'PUT', status: 204 });
 const fenced = await disableStep(f, drift);
 expect(fenced.state).toBe('DISABLING');
 expect((await scim(f, drift, driftSecret.secret, '/Users')).status).toBe(401);
 const rejected = await disableStep(f, fenced, 409);
 expect(rejected.error).toBe('membership_conflict');
 expect((await f.call(`${endpoint(f)}/${drift.id}`)).state).toBe('DISABLING');
 expect((await f.call(`${nativeBase(f)}/organizations/${f.org.id}/members`)).map(value => value.id)).toContain(driftUser.native.id);
 expect(await stack.sql(`SELECT count(*) FROM IDP_PROVISION_RESOURCE WHERE CONNECTION_ID=${literal(drift.id)} AND ACTIVE=TRUE`)).toBe('1');
 await f.call(membership, { method: 'DELETE', status: 204 });
 await finishDisable(f, fenced);
 expect(await f.call(`${nativeBase(f)}/users/${driftUser.native.id}`)).toMatchObject({ id: driftUser.native.id, enabled: true });
});

test('native deletion of managed objects does not strand directory teardown', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const row = await activate(f, await connection(f));
 const { secret } = await credential(f, row);
 const removed = await createUser(f, row, secret);
 const survivor = await createUser(f, row, secret);
 const name = `Staff ${randomUUID()}`;
 const group = await scim(f, row, secret, '/Groups', { method: 'POST', data: {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'], displayName: name,
  members: [{ value: removed.result.body.id }, { value: survivor.result.body.id }],
 } });
 expect(group.status).toBe(201);
 const groups = `${nativeBase(f)}/organizations/${f.org.id}/groups`;
 const nativeGroup = (await f.call(groups)).find(value => value.name === name);
 await f.call(`${groups}/${nativeGroup.id}`, { method: 'DELETE', status: 204 });
 await f.call(`${nativeBase(f)}/users/${removed.native.id}`, { method: 'DELETE', status: 204 });
 await finishDisable(f, row);
 expect(await f.call(`${nativeBase(f)}/users/${survivor.native.id}`)).toMatchObject({ enabled: true });
 expect((await f.call(`${nativeBase(f)}/organizations/${f.org.id}/members`)).map(value => value.id)).not.toContain(survivor.native.id);
 expect(await stack.sql(`SELECT count(*) FROM IDP_PROVISION_RESOURCE WHERE CONNECTION_ID=${literal(row.id)} AND ACTIVE=TRUE`)).toBe('0');
});

test('native capacity admits concurrent connections for different providers in one organization', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const providers = [];
 for (const alias of ['northstar-directory', 'contoso-directory']) {
  await f.call(`${nativeBase(f)}/identity-provider/instances`, { method: 'POST', status: 201,
   data: { alias, providerId: 'oidc', enabled: true, config: { clientId: alias } },
  });
  await f.call(`${nativeBase(f)}/organizations/${f.org.id}/identity-providers`,
   { method: 'POST', status: 204, data: alias });
  providers.push((await f.call(`${nativeBase(f)}/identity-provider/instances/${alias}`)).internalId);
 }
 const rows = await Promise.all(providers.map(targetProviderInternalId =>
  connection(f, { targetProviderInternalId, externalIdIsBrokerSubject: true })));
 expect(rows.map(row => row.targetProviderId)).toEqual(providers);
 expect(rows.every(row => row.state === 'DRAFT')).toBe(true);
 const duplicate = await f.call(endpoint(f), { method: 'POST', status: 409, data: {
  organizationId: f.org.id, targetProviderInternalId: providers[0],
  externalIdIsBrokerSubject: true, usersAllowed: true, groupsAllowed: true,
 } });
 expect(duplicate.error).toBe('provisioning_already_enabled');
});

test('native capacity races, credential rotation and metadata cleanup preserve identities and valid predecessors', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const before = (await f.users()).map(user => user.id).sort();
 const results = await burst(f, endpoint(f), 12, { data: { organizationId: f.org.id, externalIdIsBrokerSubject: false, usersAllowed: true, groupsAllowed: true } });
 expect(results.filter(result => result.status === 201)).toHaveLength(10); expect(results.filter(result => result.status === 409 && result.body.error === 'provisioning_connection_limit')).toHaveLength(2);
 const row = results.find(result => result.status === 201).body; const credentials = `${endpoint(f)}/${row.id}/credentials`;
 const issued = await burst(f, credentials, 6, { data: { expiresAt: seconds() + 86400 } });
 const outcomes = issued.map(({ status, body }) => [status, body.error]);
 expect(outcomes.filter(([status]) => status === 201), JSON.stringify(outcomes)).toHaveLength(2);
 expect(outcomes.filter(([status, code]) => status === 409 && code === 'provisioning_active_credential_limit'),
  JSON.stringify(outcomes)).toHaveLength(4);
 let current = issued.find(result => result.status === 201).body; const first = current;
 for (let index = 0; index < 18; index++) current = await f.call(`${credentials}/${current.id}/rotate`, { method: 'POST', status: 201, data: { expiresAt: seconds() + 86400 } });
 expect((await scim(f, row, first.secret)).status).toBe(401); expect((await scim(f, row, current.secret)).status).toBe(200);
 const rejected = await f.call(`${credentials}/${current.id}/rotate`, { method: 'POST', status: 409, data: { expiresAt: seconds() + 86400 } });
 expect(rejected.error).toBe('provisioning_total_credential_limit'); expect((await scim(f, row, current.secret)).status).toBe(200);
 const state = await f.call(`${endpoint(f)}/${row.id}`);
 await f.call(`${endpoint(f)}/${row.id}/disable`, { method: 'POST', data: { expectedVersion: state.version } });
 await f.call(endpoint(f), { method: 'POST', status: 409, data: { organizationId: f.org.id, externalIdIsBrokerSubject: false, usersAllowed: true, groupsAllowed: true } });
 for (const item of issued.filter(result => result.status === 201)) if (item.body.id !== first.id) await f.call(`${credentials}/${item.body.id}`, { method: 'DELETE', status: 204 });
 await f.call(`${credentials}/${current.id}`, { method: 'DELETE', status: 204 });
 const old = seconds() - 40 * 86400;
 await stack.sql(`UPDATE IDP_PROVISION_CREDENTIAL SET REVOKED_AT=${old} WHERE CONNECTION_ID=${literal(row.id)} AND REVOKED=TRUE`);
 await stack.sql(`UPDATE IDP_PROVISION_CONNECTION SET STATE_CHANGED_AT=${old},CHECKED_AT=0 WHERE ID=${literal(row.id)}`);
 await expect.poll(() => stack.sql(`SELECT count(*) FROM IDP_PROVISION_CONNECTION WHERE ID=${literal(row.id)}`), { timeout: 90_000 }).toBe('0');
 await connection(f); expect((await f.users()).map(user => user.id).sort()).toEqual(before);
});

test('native missing-client recovery retains owned access until explicit safe disable', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const client = await f.client(f.realm, { clientId: `recovery-${randomUUID()}`, protocol: 'openid-connect', enabled: true, publicClient: false, serviceAccountsEnabled: true, standardFlowEnabled: false });
 await f.call(`${nativeBase(f)}/clients/${client.id}/service-account-user`);
 const row = await activate(f, await connection(f, { clientInternalId: client.id })); const revealed = await credential(f, row); const created = await createUser(f, row, revealed.secret);
 await f.call(`${nativeBase(f)}/clients/${client.id}`, { method: 'DELETE', status: 204 });
 const recovery = await f.call(`${endpoint(f)}/${row.id}`); expect(recovery.state).toBe('RECOVERY_REQUIRED');
 expect((await scim(f, row, revealed.secret, '/Users')).status).toBe(401);
 expect((await f.call(`${nativeBase(f)}/organizations/${f.org.id}/members`)).map(value => value.id)).toContain(created.native.id);
 expect(await stack.sql(`SELECT count(*) FROM IDP_PROVISION_RESOURCE WHERE CONNECTION_ID=${literal(row.id)}`)).toBe('1');
 const rejected = await f.call(`${endpoint(f)}/${row.id}/credentials`, { method: 'POST', status: 409, data: { expiresAt: seconds() + 86400 } }); expect(rejected.error).toBe('provisioning_recovery_required');
 await finishDisable(f, recovery);
 expect((await f.call(`${nativeBase(f)}/organizations/${f.org.id}/members`)).map(value => value.id)).not.toContain(created.native.id);
 expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
});

test('native owner and SCIM source budgets cannot be evaded with invalid credentials or connection IDs', { tag: '@server' }, async ({ f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 const remaining = 60_000 - Date.now() % 60_000; if (remaining < 30_000) await new Promise(resolve => setTimeout(resolve, remaining + 100));
 await f.call(endpoint(f), { token: f.delegatedToken, status: 403 });
 const owner = await burst(f, endpoint(f), 65, { method: 'GET' });
 expect(owner.filter(result => result.status === 200)).toHaveLength(60); expect(owner.filter(result => result.status === 429)).toHaveLength(5);
 for (const result of owner.filter(result => result.status === 429)) { expect(result.retry).toBe('60'); expect(result.cache).toContain('no-store'); expect(result.body.error).toBe('rate_limit_exceeded'); }
 const invalid = await Promise.all(Array.from({ length: 130 }, async () => {
  const response = await fetch(`${f.scimBase}/${randomUUID()}/scim/v2/ServiceProviderConfig`, { headers: { Authorization: `Bearer invalid-${randomUUID()}` }, signal: AbortSignal.timeout(30_000) });
  const body = await response.json(); if (response.status === 429) { expect(response.headers.get('retry-after')).toBe('60'); expect(body.status).toBe('429'); expect(JSON.stringify(body)).not.toContain('invalid-'); } return response.status;
 }));
 expect(invalid.filter(status => status === 401)).toHaveLength(120); expect(invalid.filter(status => status === 429)).toHaveLength(10);
 const malformed = await fetch(`${f.scimBase}/${randomUUID()}/scim/v2/Users`, { method: 'POST', headers: { Authorization: 'Bearer changed-invalid', 'Content-Type': 'application/scim+json' }, body: '{malformed' });
 expect(malformed.status).toBe(429);
});

test('native owner SPA independently issues and rotates one-time secrets and disables owned access', async ({ page, f, stack }) => {
 test.skip(stack.mode === 'core', 'Add-on intentionally absent');
 await page.goto(`${f.base}/realms/master/scim-provisioning/admin`); await login(page, 'admin', 'browser-fixture-only');
 await page.getByRole('combobox', { name: 'Realm', exact: true }).selectOption(f.realm);
 await page.getByRole('combobox', { name: 'Connections for', exact: true }).selectOption(`org:${f.org.id}`);
 const workspace = page.getByRole('region', { name: 'SCIM provisioning', exact: true }); await expect(workspace).toBeVisible();
 await page.screenshot({ path: test.info().outputPath('01-scim-owner.png'), fullPage: true });
 await workspace.getByText('Create provisioning connection', { exact: true }).click();
 await workspace.getByRole('checkbox', { name: 'Groups', exact: true }).check();
 const made = page.waitForResponse(response => response.url().endsWith(endpoint(f)) && response.request().method() === 'POST');
 await workspace.getByRole('button', { name: 'Create connection', exact: true }).click();
 const row = await (await made).json(); await workspace.getByRole('button', { name: `Manage connection ${row.id}`, exact: true }).click();
 await expect(workspace.getByText('Loading credentialsâ€¦', { exact: true })).toBeHidden();
 const [issued] = await Promise.all([
  page.waitForResponse(response => response.url().endsWith(`${endpoint(f)}/${row.id}/credentials`)
   && response.request().method() === 'POST'),
  workspace.getByRole('button', { name: 'Issue credential', exact: true }).click(),
 ]);
 expect(issued.status()).toBe(201);
 const modal = page.getByRole('dialog', { name: 'Save this secret now', exact: true }); await expect(modal).toBeVisible();
 const original = await modal.locator('code').innerText(); expect(original).toMatch(/^p1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/);
 await page.screenshot({ path: test.info().outputPath('02-scim-secret-masked.png'), fullPage: true, mask: [modal.locator('code')] });
 await modal.getByRole('button', { name: 'I have saved the secret', exact: true }).click(); await expect(modal).not.toBeVisible(); expect(await page.locator('body').innerText()).not.toContain(original);
 expect(JSON.stringify(await f.call(`${endpoint(f)}/${row.id}/credentials`))).not.toContain(original);
 await workspace.getByRole('button', { name: 'Rotate', exact: true }).click(); await expect(modal).toBeVisible(); const rotated = await modal.locator('code').innerText(); expect(rotated).not.toBe(original);
 await modal.getByRole('button', { name: 'I have saved the secret', exact: true }).click();
 expect((await scim(f, row, original)).status).toBe(401); expect((await scim(f, row, rotated)).status).toBe(200);
 await workspace.getByRole('button', { name: 'Activate', exact: true }).click(); await expect(workspace.getByText('Connection activated.', { exact: true })).toBeVisible();
 const created = await createUser(f, row, rotated);
 const disable = workspace.getByRole('button', { name: 'Disable', exact: true });
 await disable.click();
 const retirement = page.getByRole('dialog', { name: 'Disable provisioning?', exact: true });
 await expect(retirement).toContainText(row.id);
 await expect(retirement).toContainText(f.org.name);
 await expect(retirement).toContainText('No identity provider');
 await retirement.getByRole('button', { name: 'Cancel', exact: true }).click();
 expect((await scim(f, row, rotated)).status).toBe(200);
 await disable.click();
 await retirement.getByRole('button', { name: 'Disable permanently', exact: true }).click();
 await expect(workspace.getByText('Connection disabled.', { exact: true })).toBeVisible();
 expect((await scim(f, row, rotated)).status).toBe(401); expect(await f.call(`${nativeBase(f)}/users/${created.native.id}`)).toMatchObject({ id: created.native.id, enabled: true });
 await page.screenshot({ path: test.info().outputPath('03-scim-disabled.png'), fullPage: true });
});
