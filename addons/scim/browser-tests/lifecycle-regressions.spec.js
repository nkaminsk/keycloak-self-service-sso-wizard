import { randomUUID } from 'node:crypto';
import { test, expect, scim, connection, activate, credential, seconds, literal } from './fixtures.js';

const patch = (...Operations) => ({ schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations });
const userSchema = 'urn:ietf:params:scim:schemas:core:2.0:User';
const groupSchema = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const admin = f => `/admin/realms/${f.realm}`;

async function createPerson(f, row, secret, name) {
 const profile = { schemas: [userSchema], userName: name, externalId: randomUUID(),
  name: { givenName: 'Taylor', familyName: 'Morgan' }, emails: [{ value: `${name}@northstar.example` }] };
 const result = await scim(f, row, secret, '/Users', { method: 'POST', data: profile });
 expect(result.status, JSON.stringify(result.body)).toBe(201);
 const [native] = await f.call(`${admin(f)}/users?username=${name}&exact=true`);
 return { id: result.body.id, nativeId: native.id, etag: result.etag, profile };
}

async function realmDirectory(f) {
 const alias = 'northstar-workforce';
 const providers = `${admin(f)}/identity-provider/instances`;
 await f.call(providers, { method: 'POST', status: 201, data: { providerId: 'oidc', enabled: true, alias, config: { clientId: alias } } });
 const { internalId } = await f.call(`${providers}/${alias}`);
 const catalogue = `${f.scimApi}/realm/connections`;
 const row = await f.call(catalogue, { method: 'POST', status: 201,
  data: { targetProviderInternalId: internalId, externalIdIsBrokerSubject: true, usersAllowed: true, groupsAllowed: true } });
 await f.call(`${catalogue}/${row.id}/activate`, { method: 'POST', data: { expectedVersion: row.version } });
 const { secret } = await f.call(`${catalogue}/${row.id}/credentials`, { method: 'POST', status: 201, data: { expiresAt: seconds() + 86400 } });
 return { row, secret, alias };
}

test('native realm-wide suspend and delete preserve an account with an independent credential', { tag: '@server' }, async ({ f }) => {
 const { row, secret, alias } = await realmDirectory(f);
 const person = await createPerson(f, row, secret, 'riley-chen');
 const native = `${admin(f)}/users/${person.nativeId}`;
 await f.call(`${native}/reset-password`, { method: 'PUT', status: 204, data: { type: 'password', value: randomUUID(), temporary: false } });
 const path = `/Users/${person.id}`;
 for (const request of [{ method: 'PATCH', data: patch({ op: 'replace', path: 'active', value: false }) }, { method: 'DELETE' }]) {
  const blocked = await scim(f, row, secret, path, request);
  expect(blocked.status).toBe(409);
  expect(blocked.body.detail).toMatch(/administrator.*credentials/i);
  const user = await scim(f, row, secret, path);
  expect(user.body).toMatchObject({ id: person.id, active: true });
  expect(user.etag).toBe(person.etag);
  expect((await f.call(native)).enabled).toBe(true);
  expect(await f.call(`${native}/federated-identity`)).toEqual(expect.arrayContaining([
   expect.objectContaining({ identityProvider: alias, userId: person.profile.externalId })]));
 }
 const password = (await f.call(`${native}/credentials`)).find(item => item.type === 'password');
 await f.call(`${native}/credentials/${password.id}`, { method: 'DELETE', status: 204 });
 expect((await scim(f, row, secret, path, { method: 'DELETE' })).status).toBe(204);
 expect((await f.call(native)).enabled).toBe(false);
});

test('native PATCH reconciles object and path Group replacement and optional filtered email removal', { tag: '@server' }, async ({ f }) => {
 const profileUrl = `${admin(f)}/users/profile`;
 const profile = await f.call(profileUrl);
 const email = profile.attributes.find(attribute => attribute.name === 'email');
 delete email.required;
 await f.call(profileUrl, { method: 'PUT', data: profile });
 const { row, secret } = await realmDirectory(f);
 const [a, b, c] = await Promise.all(['riley-chen','taylor-morgan','blake-jones'].map(name => createPerson(f, row, secret, name)));
 const collection = '/Groups';
 const group = await scim(f, row, secret, collection, { method: 'POST', data: { schemas: [groupSchema], displayName: 'Operations' } });
 expect(group.status).toBe(201);
 const path = `${collection}/${group.body.id}`;
 const request = (...ops) => scim(f, row, secret, path, { method: 'PATCH', data: patch(...ops) });
 const members = users => users.map(user => ({ value: user.id }));
 for (const desired of [[], [c], [b, c]]) {
  for (const explicit of [false, true]) {
   expect((await request({ op: 'replace', path: 'members', value: members([a,b]) })).status).toBe(200);
   const op = explicit ? { op: 'replace', path: 'members', value: members(desired) }
    : { op: 'replace', value: { members: members(desired) } };
   expect((await request(op)).status).toBe(200);
   const fresh = await scim(f, row, secret, path);
   expect(fresh.body.members.map(member => member.value).sort()).toEqual(desired.map(user => user.id).sort());
  }
 }
 const removeAddress = value => scim(f, row, secret, `/Users/${a.id}`, { method: 'PATCH',
  data: patch({ op: 'remove', path: `emails[value eq ${JSON.stringify(value)}]` }) });
 expect((await removeAddress('old-address@northstar.example')).status).toBe(200);
 expect((await scim(f, row, secret, `/Users/${a.id}`)).body.emails[0].value).toBe(a.profile.emails[0].value);
 expect((await removeAddress(a.profile.emails[0].value)).status).toBe(200);
 expect((await scim(f, row, secret, `/Users/${a.id}`)).body.emails ?? []).toEqual([]);
 expect((await f.call(`${admin(f)}/users/${a.nativeId}`)).email ?? null).toBeNull();
});

test('native high-fanout offboarding commits bounded batches and resumes after interruption and contention', { tag: '@server' }, async ({ f, stack }) => {
 test.setTimeout(360_000);
 test.skip(stack.database !== 'postgres', 'The bulk fixture uses PostgreSQL generate_series');
 const row = await activate(f, await connection(f));
 const { secret } = await credential(f, row);
 const person = await createPerson(f, row, secret, 'avery-morgan');
 const realm = literal((await f.call(admin(f))).id);
 const org = literal(f.org.id), conn = literal(row.id), uid = literal(person.nativeId);
 const prefix = literal(randomUUID().slice(0,8));
 await stack.sql(`BEGIN;
  CREATE TEMPORARY TABLE fanout_fixture AS SELECT concat(${prefix},'-',i) AS gid FROM generate_series(1,3007) i;
  INSERT INTO KEYCLOAK_GROUP (ID,NAME,REALM_ID,PARENT_GROUP,TYPE,ORG_ID)
   SELECT gid,gid,${realm},o.GROUP_ID,1,${org} FROM fanout_fixture,ORG o WHERE o.ID=${org};
  INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
   SELECT ${uid},gid,'UNMANAGED' FROM fanout_fixture;
  INSERT INTO IDP_PROVISION_RESOURCE (ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED)
   SELECT concat(gid,'-scim'),${realm},${conn},'GROUP',gid,gid,true,false FROM fanout_fixture;
  COMMIT;
  ANALYZE KEYCLOAK_GROUP; ANALYZE USER_GROUP_MEMBERSHIP; ANALYZE IDP_PROVISION_RESOURCE;`);
 const path = `/Users/${person.id}`;
 const batchTimes=[];
 const suspend = async () => {
  const start=performance.now();
  const result=await scim(f, row, secret, path, { method: 'PATCH', headers: { 'If-Match': person.etag },
   data: patch({ op: 'replace', path: 'active', value: false }) });
  batchTimes.push(Math.round(performance.now()-start));
  return result;
 };
 const remaining = async () => Number(await stack.sql(`SELECT count(*) FROM USER_GROUP_MEMBERSHIP m JOIN IDP_PROVISION_RESOURCE p
  ON p.NATIVE_ID=m.GROUP_ID WHERE m.USER_ID=${uid} AND p.CONNECTION_ID=${conn} AND p.KIND='GROUP'`));
 const partial = await suspend();
 expect(partial.status, JSON.stringify(partial.body)).toBe(503);
 expect(partial.retryAfter).toBe('1');
 expect(partial.body.detail).toMatch(/retry/i);
 expect(await remaining()).toBe(2907);
 expect((await scim(f, row, secret, path)).etag).toBe(person.etag);
 const competing = await scim(f, row, secret, '/Groups', { method: 'POST',
  data: { schemas: [groupSchema], displayName: 'New project', members: [{ value: person.id }] } });
 expect(competing.status).toBe(409);
 expect((await Promise.all([suspend(),suspend()])).map(result => result.status)).toEqual([503,503]);
 expect(await remaining()).toBe(2707);
 for(let pending=2707;pending>0;pending-=100){
  const result=await suspend();
  expect(result.status,JSON.stringify(result.body)).toBe(pending>100?503:200);
 }
 expect(await remaining()).toBe(0);
 expect((await scim(f, row, secret, path)).body.active).toBe(false);
 const restored=await scim(f,row,secret,path,{method:'PATCH',data:patch({op:'replace',path:'active',value:true})});
 expect(restored.status).toBe(200);
 await stack.sql(`INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
  SELECT ${uid},NATIVE_ID,'UNMANAGED' FROM IDP_PROVISION_RESOURCE WHERE CONNECTION_ID=${conn} AND KIND='GROUP' ORDER BY ID LIMIT 105`);
 const remove=()=>scim(f,row,secret,path,{method:'DELETE',headers:{'If-Match':restored.etag}});
 expect((await remove()).status).toBe(503);
 expect(await remaining()).toBe(5);
 expect((await remove()).status).toBe(204);
 expect(await remaining()).toBe(0);
 expect((await scim(f,row,secret,path)).status).toBe(404);
 await test.info().attach('offboarding-batches',{contentType:'application/json',
  body:JSON.stringify({memberships:3007,batchSize:100,elapsedMilliseconds:batchTimes})});
});
