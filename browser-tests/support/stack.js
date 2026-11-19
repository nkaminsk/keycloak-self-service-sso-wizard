import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { tlsProxy } from './tls.js';
import { readMailbox } from './native-email.js';
import net from 'node:net';
const exec = promisify(execFile);
const cwd = fileURLToPath(new URL('..', import.meta.url));
export const adminPassword = 'browser-fixture-only';

export async function startStack({ webhooks = false, database = process.env.IDP_BROWSER_DB || 'postgres',
  dynamicBackchannel = false,
  sessionIdleSeconds = 1800,
  prebuiltImage = process.env.IDP_BROWSER_PREBUILT_IMAGE,
  providerFilename = process.env.IDP_BROWSER_PROVIDER_FILENAME || 'keycloak-self-service-sso-wizard.jar',
  composeFiles = [],
  realmWideLinks = true, subnet = process.env.IDP_BROWSER_SUBNET,
  relativePath = process.env.IDP_BROWSER_RELATIVE_PATH || '' } = {}) {
  const project = `idp-browser-${randomUUID().slice(0, 12)}`;
  const path = relativePath;
  if (!/^(?:\/[A-Za-z0-9_-]+)*$/.test(path)) throw new Error('Invalid fixture relative path');
  if (!['postgres', 'mysql'].includes(database)) throw new Error('Unsupported fixture database');
  if (!Number.isInteger(sessionIdleSeconds) || sessionIdleSeconds < 60 || sessionIdleSeconds > 3600) throw new Error('Invalid fixture idle timeout');
  if (subnet && (!/^10\.(?:\d{1,3})\.(?:\d{1,3})\.0\/24$/.test(subnet) || subnet.split(/[./]/).slice(0,4).some(value => Number(value) > 255))) throw new Error('Invalid private fixture subnet');
  if (!/^[A-Za-z0-9._-]+\.jar$/.test(providerFilename)) throw new Error('Invalid fixture provider filename');
  const image = prebuiltImage || `keycloak-self-service-sso-wizard:browser-${database}-${createHash('sha256').update(path).digest('hex').slice(0, 8)}-${project.slice(12)}`;
  let proxy;
  const hostPort = await freeLoopbackPort();
  const compose = (...args) => exec('docker', ['compose', '-f', 'compose.yml',
    ...(database === 'mysql' ? ['-f', 'compose.mysql.yml'] : []),
    ...composeFiles.flatMap(file => ['-f', file]),
    ...(dynamicBackchannel ? ['-f', 'compose.discovery.yml'] : []),
    ...(webhooks ? ['-f', 'compose.webhooks.yml'] : []),
    ...(subnet ? ['-f', 'compose.subnet.yml'] : []), '-p', project, ...args],
    { cwd, timeout: 600_000, maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, IDP_BROWSER_HOST_PORT: String(hostPort), IDP_BROWSER_IMAGE: image,
        IDP_BROWSER_FRONTEND_URL: `http://localhost:${hostPort}${path}`,
        IDP_BROWSER_RELATIVE_PATH: path || '/',
        IDP_BROWSER_SESSION_IDLE_SECONDS: String(sessionIdleSeconds),
        IDP_BROWSER_ALLOW_REALM_WIDE_LINKS: String(realmWideLinks), ...(subnet ? { IDP_BROWSER_SUBNET: subnet } : {}) } });
  try {
    await compose('up', '-d', prebuiltImage ? '--no-build' : '--build', 'keycloak');
    const { stdout } = await compose('port', 'keycloak', '8080');
    const port = stdout.trim().split(':').at(-1);
    const backend = `http://localhost:${port}`;
    if (process.env.IDP_BROWSER_TLS === '1') proxy = await tlsProxy(backend);
    const base = (proxy?.origin || backend) + path;
    await ready(base, database);
    // Read the running container, not a mutable image tag another concurrent suite can replace.
    const { stdout: container } = await compose('ps', '-q', 'keycloak');
    const { stdout: identity } = await exec('docker', ['inspect', container.trim(), '--format', '{{.Image}}'], { cwd });
    const { stdout: providerHash } = await compose('exec', '-T', 'keycloak', 'sha256sum', `/opt/keycloak/providers/${providerFilename}`);
    if (!/^[a-f0-9]{64}\s/.test(providerHash)) throw new Error('Could not verify running provider JAR');
    console.log(`Running provider JAR SHA256 ${providerHash.split(/\s/)[0]}`);
    return { base, path, project, compose, mailbox: () => readMailbox(compose), image: identity.trim(), stop: async () => {
      try { await compose('down', '-v', '--remove-orphans'); } finally { if (proxy) await proxy.close(); }
    },
      restart: async () => { await compose('restart', 'keycloak'); await ready(base, database); } };
  } catch (error) {
    const logs = await compose('logs', '--tail', '50').catch(() => ({ stdout: '' }));
    await compose('down', '-v', '--remove-orphans');
    if (proxy) await proxy.close();
    throw new Error(`${error.message}\n${logs.stdout}`);
  }
}

async function ready(base, database) {
  // MySQL applies the complete Keycloak schema on a fresh volume before it serves the first request.
  const deadline = Date.now() + (database === 'mysql' ? 300_000 : 180_000);
  while (true) {
    try {
      if ((await fetch(`${base}/realms/master/.well-known/openid-configuration`, { signal: AbortSignal.timeout(3000) })).ok) return;
    } catch { /* startup */ }
    if (Date.now() > deadline) throw new Error('Disposable Keycloak startup timed out');
    await new Promise(resolve => setTimeout(resolve, 500));
  }
}

async function freeLoopbackPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}
