import { test, expect } from '@playwright/test';
import { Fixture } from '../support/fixtures.js';
import { releaseStack } from './stack.js';

test('scheduled maintenance drains a backlog across realms and preserves live records', { tag: '@server' }, async () => {
  test.setTimeout(600_000);
  const stack = await releaseStack();
  try {
    const f = new Fixture(stack);
    await f.init();
    const realms = [f.realm, f.idpRealm];
    expect(realms.every(name => /^[a-zA-Z0-9-]+$/.test(name))).toBe(true);
    const realmIds = `SELECT id, row_number() over (ORDER BY id) AS n FROM realm WHERE name IN ('${realms[0]}','${realms[1]}')`;
    const now = Math.floor(Date.now() / 1000);
    await stack.sql(`
      BEGIN;
      INSERT INTO IDP_SETUP_AUDIT_EVENT (ID,REALM_ID,EVENT_TYPE,OUTCOME,CREATED_AT)
      SELECT 'retention-a-' || i,r.id,'ACTIVATED','SUCCESS',CASE WHEN i=2511 THEN ${now} ELSE 1 END
      FROM generate_series(1,2511) i JOIN (${realmIds}) r ON r.n=1+mod(i,2);
      INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,PURPOSE,STATUS,CREATED_AT,EXPIRES_AT,ACTIVATING_AT)
      SELECT 'retention-l-' || i,r.id,'CREATE',
             CASE WHEN i <= 205 OR i>=1022 THEN 'ACTIVE' WHEN i<=410 THEN 'EXPIRED' WHEN i=1021 THEN 'ACTIVATING' ELSE 'REVOKED' END,
             1, CASE WHEN i=1022 THEN ${now + 3600} WHEN i <=205 OR i IN (1021,1023) THEN ${now - 3600} ELSE 1 END,
             CASE WHEN i=1021 THEN 1 ELSE NULL END
      FROM generate_series(1,1023) i JOIN (${realmIds}) r ON r.n=1+mod(i,2);
      CREATE FUNCTION fixture_reject_single_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'Simulated failure for one due link'; END; $$;
      CREATE TRIGGER fixture_expiry_failure BEFORE UPDATE OF STATUS ON IDENTITY_PROVIDER_SETUP_LINK
      FOR EACH ROW WHEN (OLD.ID='retention-l-1023' AND NEW.STATUS='EXPIRED')
      EXECUTE FUNCTION fixture_reject_single_expiry();
      COMMIT;`);
    // The active invitation and the fresh audit event must survive even after all due batches have committed.
    await expect.poll(async () => (await stack.sql(`SELECT
        (SELECT count(*) FROM IDP_SETUP_AUDIT_EVENT WHERE ID LIKE 'retention-a-%'),
        count(*), count(*) FILTER (WHERE STATUS='EXPIRED'), count(*) FILTER (WHERE STATUS='ACTIVE'),
        count(*) FILTER (WHERE STATUS='FAILED')
        FROM IDENTITY_PROVIDER_SETUP_LINK WHERE ID LIKE 'retention-l-%'`)),
      { timeout: 380_000, intervals: [1500, 5000] }).toBe('1|208|205|2|1');
    expect(await stack.sql("SELECT status FROM IDENTITY_PROVIDER_SETUP_LINK WHERE id='retention-l-1023'")).toBe('ACTIVE');
  } finally {
    await stack.stop();
  }
});
