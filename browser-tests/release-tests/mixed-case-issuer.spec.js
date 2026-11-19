import { test, expect } from '@playwright/test';
import { Agent, getGlobalDispatcher, setGlobalDispatcher } from 'undici';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, unlink, rmdir, chmod } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Fixture } from '../support/fixtures.js';
import { adminPassword, startStack } from '../support/stack.js';
import { openLink, wizardDraft, probe, sessionRequest, activate, applicationLogin }
  from '../support/ui.js';

import { fileURLToPath } from 'node:url';
import { currentReleaseImage } from './stack.js';

test.use({ ignoreHTTPSErrors: true, screenshot: 'off' });

test('mixed-case OIDC issuer survives two sign-ins, activation and subsequent application login', { tag: '@server' },
  async ({ page, browser }) => {
    test.setTimeout(360_000);
    const folder = await mkdtemp(join(tmpdir(), 'release-oidc-smoke-'));
    const certPath = join(folder, 'upstream.crt');
    const keyPath = join(folder, 'upstream.key');
    const previous = getGlobalDispatcher();
    const previousPort = process.env.RELEASE_SMOKE_UPSTREAM_PORT;
    const previousCertDir = process.env.RELEASE_SMOKE_CERT_DIR;
    let stack, dispatcher;
    try {
      const server = net.createServer();
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      const port = server.address().port;
      await new Promise(resolve => server.close(resolve));
      process.env.RELEASE_SMOKE_UPSTREAM_PORT = String(port);
      process.env.RELEASE_SMOKE_CERT_DIR = folder.replaceAll('\\', '/');
      const openssl = process.platform === 'win32' ? join(process.env.ProgramFiles, 'Git', 'usr', 'bin', 'openssl.exe') : 'openssl';
      await promisify(execFile)(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj',
        '/CN=smoke-upstream', '-addext', 'subjectAltName=DNS:smoke-upstream,DNS:localhost',
        '-addext', 'basicConstraints=critical,CA:TRUE', '-out', certPath, '-keyout', keyPath]);
      await chmod(keyPath, 0o644);
      dispatcher = new Agent({ connect: { ca: await readFile(certPath) } });
      setGlobalDispatcher(dispatcher);
      const artifact = await currentReleaseImage();
      const compose = fileURLToPath(new URL('./compose.tls-issuer.yml', import.meta.url));
      stack = await startStack({ prebuiltImage: artifact.image, composeFiles: [compose] });
      const digest = (await stack.compose('exec', '-T', 'keycloak', 'sha256sum',
        '/opt/keycloak/providers/keycloak-self-service-sso-wizard.jar')).stdout.split(/\s/)[0];
      expect(digest).toBe(artifact.jarSha256);
      const issuerBase = `https://LoCaLhOsT:${port}`;
      await expect.poll(async () => {
        try {
          return (await fetch(`${issuerBase}/realms/master/.well-known/openid-configuration`,
            { signal: AbortSignal.timeout(2500) })).status;
        } catch { return 0; }
      }, { timeout: 150_000 }).toBe(200);
      const ids = await Promise.all(['keycloak', 'smoke-upstream'].map(async service =>
        (await stack.compose('ps', '-q', service)).stdout.trim()));
      expect(ids.every(Boolean)).toBe(true);
      expect(new Set(ids).size).toBe(2);
      const f = new Fixture(stack);
      await f.init();
      const issuer = new Fixture({ ...stack, base: issuerBase });
      issuer.token = await issuer.loginToken('master', 'admin', adminPassword);
      const realm = 'independent-oidc';
      await issuer.call('/admin/realms', { method: 'POST', status: 201,
        data: { realm, enabled: true, sslRequired: 'none', registrationAllowed: false } });
      f.fixtureUser = await issuer.user(realm, 'fixture-user', 'person@acme.example');
      const clientId = 'fit-for-release';
      const clientSecret = 'fixture-independent-oidc-client';
      const client = await issuer.client(realm, { clientId, secret: clientSecret, protocol: 'openid-connect',
        enabled: true, publicClient: false, standardFlowEnabled: true, redirectUris: [],
        defaultClientScopes: ['profile', 'email'] });
      const discovery = await (await fetch(`${issuerBase}/realms/${realm}/.well-known/openid-configuration`)).json();
      const backchannel = `https://smoke-upstream:8443/realms/${realm}/protocol/openid-connect`;
      expect(discovery.issuer).toBe(`${issuerBase}/realms/${realm}`);
      f.oidc = { issuer: discovery.issuer, authorizationUrl: discovery.authorization_endpoint,
        tokenUrl: `${backchannel}/token`, userInfoUrl: `${backchannel}/userinfo`,
        jwksUrl: `${backchannel}/certs`, clientId, clientSecret };
      f.pin = async (provider, callback) => {
        expect(provider).toBe('oidc');
        await issuer.call(`/admin/realms/${realm}/clients/${client.id}`, {
          method: 'PUT', status: 204, data: { ...client, redirectUris: [callback] },
        });
      };
      await openLink(page, await f.issue('oidc'));
      await wizardDraft(page, f);
      await (await probe(page, 1)).close();
      await (await probe(page, 2)).close();
      expect((await sessionRequest(page, f, '/probe-result')).body).toMatchObject({
        verdict: 'STABLE_CONFIRMED', sameUser: true, subjectStable: true,
      });
      await activate(page);
      const [{ alias, config }] = await f.providers();
      expect(config.issuer).toBe(discovery.issuer);
      const trustedLoopbackBrowser = { newContext: () => browser.newContext({ ignoreHTTPSErrors: true }) };
      const localId = await applicationLogin(trustedLoopbackBrowser, f, alias);
      expect(await applicationLogin(trustedLoopbackBrowser, f, alias)).toBe(localId);
      const account = (await f.federation()).find(entry => entry.user.id === localId);
      expect(account.links).toHaveLength(1);
      expect(account.links[0]).toMatchObject({ identityProvider: alias, userId: f.fixtureUser.id });
      console.log('Verified independent Keycloak issuer container, TLS token/JWKS, two wizard probes, activation, and federated account reuse.');
    } finally {
      try { if (stack) await stack.stop(); } finally {
        if (previousPort === undefined) delete process.env.RELEASE_SMOKE_UPSTREAM_PORT;
        else process.env.RELEASE_SMOKE_UPSTREAM_PORT = previousPort;
        if (previousCertDir === undefined) delete process.env.RELEASE_SMOKE_CERT_DIR;
        else process.env.RELEASE_SMOKE_CERT_DIR = previousCertDir;
        setGlobalDispatcher(previous);
        if (dispatcher) await dispatcher.close();
        await Promise.all([unlink(certPath).catch(() => {}), unlink(keyPath).catch(() => {})]);
        await rmdir(folder);
      }
    }
  });