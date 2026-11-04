import { test, expect } from '@playwright/test';
import { Fixture } from '../support/fixtures.js';
import { adminPassword } from '../support/stack.js';
import { releaseStack, currentReleaseImage } from './stack.js';
import { openLink, wizardDraft, sessionRequest, applicationLogin } from '../support/ui.js';

const quote = value => `'${String(value).replaceAll("'", "''")}'`;

test('current artifact preserves accounts and setup sessions across restart and backup restore', async ({ browser }, info) => {
  const artifact = await currentReleaseImage();
  const stack = await releaseStack();
  const f = new Fixture(stack);
  const recipient = await browser.newContext();
  const verifyArtifact = async () => {
    const { stdout } = await stack.compose('exec', '-T', 'node1', 'sha256sum', '/opt/keycloak/providers/keycloak-self-service-sso-wizard.jar');
    expect(stdout.split(/\s/)[0]).toBe(artifact.jarSha256);
  };
  const restart = async () => {
    await stack.startNode(1, true);
    f.token = await f.loginToken('master', 'admin', adminPassword);
  };
  try {
    await f.init();
    await verifyArtifact();
    await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201, data: {
      alias: 'existing-live', providerId: 'oidc', enabled: true,
      config: { ...f.oidc, defaultScope: 'openid email profile', validateSignature: 'true', useJwksUrl: 'true' },
    } });
    const provider = (await f.providers())[0];
    await f.pin('oidc', `${f.base}/realms/${f.realm}/broker/existing-live/endpoint`);
    const existingUser = await applicationLogin(browser, f, 'existing-live');
    const federation = await f.federation();
    const wizard = await recipient.newPage();
    await openLink(wizard, await f.issue());
    await wizardDraft(wizard, f);
    const session = (await sessionRequest(wizard, f, '')).session;
    const unused = await f.issue();
    const realmId = (await f.call(`/admin/realms/${f.realm}`)).id;
    const linkState = () => stack.sql(`select json_agg(x order by id) from
      (select id,status,token_hash,session_token_hash,csrf_token_hash,draft_revision,policy_hash
       from identity_provider_setup_link where realm_id=${quote(realmId)}) x`);
    const before = await linkState();
    const checkRecovered = async () => {
      await verifyArtifact();
      expect((await f.call('/admin/serverinfo')).systemInfo.version).toBe(artifact.keycloak);
      expect(await linkState()).toBe(before);
      expect((await f.providers()).find(p => p.alias === 'existing-live')).toEqual(provider);
      expect(await f.federation()).toEqual(federation);
      await wizard.reload();
      expect((await sessionRequest(wizard, f, '')).session).toEqual(session);
      expect(await applicationLogin(browser, f, 'existing-live')).toBe(existingUser);
    };
    await stack.stopNodes();
    const backup = await stack.backup('current-state');
    console.log(`Current artifact ${artifact.jarSha256}; recovery backup SHA256 ${backup.sha256}`);
    await restart();
    await checkRecovered();
    // Change durable state so recovery proves that the exported backup, rather than the live DB, was restored.
    await f.issue('saml');
    expect(await linkState()).not.toBe(before);
    await stack.stopNodes();
    await stack.restore('current-state');
    await restart();
    await checkRecovered();
    const freshContext = await browser.newContext();
    try {
      const page = await freshContext.newPage();
      await openLink(page, unused);
      await expect(page.getByTestId('next')).toBeVisible();
    } finally { await freshContext.close(); }
    await info.attach('current-artifact-recovery-evidence', { contentType: 'application/json', body: JSON.stringify({
      project: stack.project, browser: info.project.name, image: artifact.image, jarSha256: artifact.jarSha256,
      backupSha256: backup.sha256, nativeAccount: existingUser, realm: f.realm,
      restartAndRestorePreserveAccountAndSetupSessions: true, recoveredUnusedInvitation: true,
      priorPluginVersionsUsed: false,
    }, null, 2) });
  } finally {
    try { await recipient.close(); } finally { await stack.stop(); }
  }
});
