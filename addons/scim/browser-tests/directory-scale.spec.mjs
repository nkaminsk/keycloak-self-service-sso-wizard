import { randomUUID } from 'node:crypto';
import { Fixture } from '../../../browser-tests/support/fixtures.js';
import { test, expect, initializeScimFixture, connection, activate, credential, scim, literal } from './fixtures.js';

test('combined PostgreSQL measures visible directory pages beyond ten thousand records', { tag: '@server' }, async ({ stack }, info) => {
 test.setTimeout(600000);
 // This project's only test owns the disposable stack. Worker teardown removes its entire database.
 const f = new Fixture(stack);
 await initializeScimFixture(f, stack);
 const providerFile = '/opt/keycloak/providers/keycloak-self-service-sso-wizard.jar';
 const actualHash = (await stack.compose('exec', '-T', 'keycloak', 'sha256sum', providerFile)).stdout.split(/\s+/)[0];
 if (process.env.SCIM_BENCH_SHA256) expect(actualHash).toBe(process.env.SCIM_BENCH_SHA256);
 const row = await activate(f, await connection(f)); const { secret } = await credential(f, row);
 const realm = literal((await f.call(`/admin/realms/${f.realm}`)).id);
 const org = literal(f.org.id); const conn = literal(row.id);
 const tag = randomUUID().slice(0,8); const prefix = literal(tag);
 const sequence = 'SELECT generate_series(1,10005) AS i';
 const label = "lpad(cast(i as text),5,'0')";
 // Seed local records in one transaction. Refresh the planner statistics just as a growing directory would.
 await stack.sql(`BEGIN;
  CREATE TEMPORARY TABLE directory_fixture AS SELECT i, ${label} AS label,
   concat(${prefix},'-u-',${label}) AS uid,concat(${prefix},'-g-',${label}) AS gid FROM (${sequence}) numbers;
  INSERT INTO USER_ENTITY (ID,USERNAME,REALM_ID,ENABLED,EMAIL_VERIFIED,NOT_BEFORE)
   SELECT uid,concat('employee-',label),${realm},true,false,0 FROM directory_fixture;
  INSERT INTO KEYCLOAK_GROUP (ID,NAME,REALM_ID,PARENT_GROUP,TYPE,ORG_ID)
   SELECT gid,concat('Team ',label),${realm},o.GROUP_ID,1,${org} FROM directory_fixture,ORG o WHERE o.ID=${org};
  INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
   SELECT uid,o.GROUP_ID,'UNMANAGED' FROM directory_fixture,ORG o WHERE o.ID=${org} AND i<>5002;
  INSERT INTO USER_GROUP_MEMBERSHIP (USER_ID,GROUP_ID,MEMBERSHIP_TYPE)
   SELECT uid,gid,'UNMANAGED' FROM directory_fixture;
  INSERT INTO IDP_PROVISION_RESOURCE (ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED)
   SELECT concat(uid,'-scim'),${realm},${conn},'USER',uid,label,uid,true,true FROM directory_fixture;
  INSERT INTO IDP_PROVISION_RESOURCE (ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED)
   SELECT concat(gid,'-scim'),${realm},${conn},'GROUP',gid,label,gid,true,false FROM directory_fixture;
  COMMIT;
  ${['USER_ENTITY','KEYCLOAK_GROUP','USER_GROUP_MEMBERSHIP','IDP_PROVISION_RESOURCE'].map(table => `ANALYZE ${table};`).join(' ')}`);

 const timings = [];
 for (const collection of ['Users','Groups']) {
  const prefixFilter = collection === 'Users' ? 'userName sw "employee-"' : 'displayName sw "Team "';
  const marker = collection === 'Users' ? 'u' : 'g';
  for (const [purpose,filter,start,count,total,expected] of [
   ['first',prefixFilter,1,2,10004,['00001','00002']],
   ['visibility boundary',prefixFilter,5001,2,10004,['05001','05003']],
   ['deep',prefixFilter,10003,5,10004,['10004','10005']],
   ['past end',prefixFilter,20000,5,10004,[]],
   ['count only',prefixFilter,1,0,10004,[]],
   ['selective','externalId eq "10005"',1,1,1,['10005']],
  ]) {
   await test.step(`${collection} ${purpose}`, async () => {
    const query = new URLSearchParams({filter,startIndex:start,count});
    const began = performance.now();
    const result = await scim(f,row,secret,`/${collection}?${query}`);
    const ms = Math.round(performance.now()-began);
    expect(result.status).toBe(200);
    expect(result.body).toMatchObject({totalResults:total,startIndex:start,itemsPerPage:expected.length});
    expect(result.body.Resources.map(item=>item.id)).toEqual(expected.map(label=>`${tag}-${marker}-${label}-scim`));
    expect(result.body.Resources.map(item=>item.externalId)).toEqual(expected);
    if(collection==='Groups') for(const item of result.body.Resources)
     expect(item.members.map(member=>member.value)).toEqual([item.id.replace('-g-','-u-')]);
    timings.push({collection,purpose,filter,start,count,total,returned:expected,ms});
   });
  }
 }

 const walk=[];
 for (const collection of ['Users','Groups']) {
  const prefix=collection==='Users'?'userName':'displayName';
  const prefixValue=collection==='Users'?'employee-':'Team ';
  const filter=prefix+' sw "'+prefixValue+'04" or '+prefix+' sw "'+prefixValue+'05"';
  const labels=[];
  for(let start=1;start<=2001;start+=100) {
   const params={filter,startIndex:start,count:100};
   const viaPost=(start-1)%200===100;
   await test.step(`${collection} ${viaPost ? 'POST .search' : 'GET'} startIndex=${start} count=100`, async () => {
    const began = performance.now();
    const result=viaPost?await scim(f,row,secret,'/'+collection+'/.search',{method:'POST',data:{schemas:['urn:ietf:params:scim:api:messages:2.0:SearchRequest'],...params}})
       :await scim(f,row,secret,'/'+collection+'?'+new URLSearchParams(params));
    expect(result.status).toBe(200);
    expect(result.body.totalResults).toBe(1999);
    expect(result.body.startIndex).toBe(start);
    expect(result.body.itemsPerPage).toBe(Math.min(100,Math.max(0,2000-start)));
    labels.push(...result.body.Resources.map(x=>x.externalId));
    timings.push({collection, purpose:'consecutive', method:viaPost ? 'POST' : 'GET', start, count:100,
     returned:result.body.itemsPerPage, ms:Math.round(performance.now()-began)});
   });
  }
  const expected=Array.from({length:2000},(_,i)=>i+4000).filter(i=>i!==5002).map(i=>String(i).padStart(5,'0'));
  expect(labels).toEqual(expected);
  walk.push({collection,pages:21,distinctIds:new Set(labels).size,first:labels[0],last:labels.at(-1),hidden:'05002',total:expected.length});
 }
 await info.attach('continuous-pages',{body:JSON.stringify(walk),contentType:'application/json'});
 await info.attach('scale-timings',{body:JSON.stringify({providerSha256:actualHash,imageId:stack.image,fixture:{users:10005,groups:10005,userGroupMembershipEdges:20009,visiblePerCollection:10004,analysed:true},timings},null,2),contentType:'application/json'});
});
