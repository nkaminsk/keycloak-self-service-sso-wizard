import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { readMailbox } from '../support/native-email.js';

const exec = promisify(execFile);
const cwd = fileURLToPath(new URL('..', import.meta.url));
const evidence = fileURLToPath(new URL('../../target/release-validation/', import.meta.url));
export async function currentReleaseImage() {
  const manifest = JSON.parse(await readFile(path.join(evidence, 'images.json'), 'utf8'));
  if (!manifest.current?.image || !manifest.current?.jarSha256) {
    throw new Error('Build the current release artifact with npm run test:release before running the fixtures');
  }
  return manifest.current;
}

export async function releaseStack({ cluster = false, exchangeLimit = 10000, sessionLimit = 10000,
  outbox = false } = {}) {
  const project = `idp-release-${randomUUID().slice(0, 12)}`;
  const ports = [await freePort(), await freePort()];
  const { image, jarSha256 } = await currentReleaseImage();
  let selected = 1;
  const counts = [0, 0];
  const backups = new Map();
  const proxy = http.createServer((request, response) => {
    const forced = Number(request.headers['x-release-fixture-node']);
    const node = forced === 1 || forced === 2 ? forced : selected;
    counts[node - 1]++;
    const incoming = new URL(request.url, 'http://fixture.invalid');
    const destination = new URL(`http://127.0.0.1:${ports[node - 1]}`);
    destination.pathname = incoming.pathname; destination.search = incoming.search;
    const headers = { ...request.headers, host: new URL(origin).host,
      'x-forwarded-proto': 'http', 'x-forwarded-host': new URL(origin).host,
      'x-forwarded-port': String(proxy.address().port), 'x-forwarded-for': '127.0.0.1' };
    delete headers['x-release-fixture-node'];
    const upstream = http.request(destination, { method: request.method, headers }, reply => {
      response.writeHead(reply.statusCode, reply.headers); reply.pipe(response);
    });
    upstream.on('error', () => {
      if (!response.headersSent) response.writeHead(502);
      response.end('Disposable fixture node unavailable');
    });
    request.pipe(upstream);
  });
  await new Promise((resolve, reject) => { proxy.once('error', reject); proxy.listen(0, '127.0.0.1', resolve); });
  const origin = `http://localhost:${proxy.address().port}`;
  const compose = (...args) => exec('docker', ['compose', '-f', 'compose.release.yml',
    ...(process.env.IDP_BROWSER_SUBNET ? ['-f', 'compose.subnet.yml'] : []),
    ...(outbox ? ['-f', 'compose.outbox.yml'] : []), '-p', project, ...args], {
    cwd, timeout: 600_000, maxBuffer: 8 * 1024 * 1024, env: { ...process.env,
      IDP_RELEASE_IMAGE: image, IDP_RELEASE_ORIGIN: origin,
      IDP_RELEASE_PORT1: String(ports[0]), IDP_RELEASE_PORT2: String(ports[1]),
      IDP_RELEASE_EXCHANGE_LIMIT: String(exchangeLimit),
      IDP_RELEASE_SESSION_LIMIT: String(sessionLimit) },
  });
  const logs = async node => (await compose('logs', '--no-color', node)).stdout;
  const viewSize = async node => {
    const matches = [...(await logs(node)).matchAll(/ISPN000094:.*?\((\d+)\)/g)];
    return matches.length ? Number(matches.at(-1)[1]) : 0;
  };
  const waitView = async (nodes, size) => poll(async () => {
    const views = await Promise.all(nodes.map(n => viewSize(`node${n}`)));
    return views.every(v => v === size);
  }, `Cluster did not reach ${size} members on nodes ${nodes}`, 120_000);
  const sql = async statement => (await compose('exec', '-T', 'postgres', 'psql', '-U', 'keycloak',
    '-d', 'keycloak', '-At', '-v', 'ON_ERROR_STOP=1', '-c', statement)).stdout.trim();
  const stopNodes = async () => { await compose('--profile', 'second-node', 'stop', 'node1', 'node2'); };
  const startNode = async (node, recreate = false) => {
    await compose('up', '-d', ...(recreate ? ['--force-recreate'] : []), `node${node}`);
    await ready(`http://localhost:${ports[node - 1]}`);
  };
  const saveLogs = async () => {
    await mkdir(path.join(evidence, project), { recursive: true });
    await writeFile(path.join(evidence, project, 'servers.log'), (await compose('logs', '--no-color')).stdout);
  };
  const stop = async () => {
    try { await saveLogs(); } finally {
      try {
        await compose('--profile', 'second-node', 'down', '-v', '--remove-orphans');
        const remaining = await exec('docker', ['ps', '-aq', '--filter', `label=com.docker.compose.project=${project}`]);
        if (remaining.stdout.trim()) throw new Error(`Fixture cleanup left containers in ${project}`);
      }
      finally { proxy.closeAllConnections(); await new Promise(resolve => proxy.close(resolve)); }
    }
  };
  try {
    await startNode(1);
    const running = await compose('exec', '-T', 'node1', 'sha256sum', '/opt/keycloak/providers/keycloak-self-service-sso-wizard.jar');
    if (running.stdout.trim().split(/\s+/)[0] !== jarSha256) throw new Error('Running provider differs from the release JAR');
    console.log(`Running provider JAR SHA256 ${jarSha256}`);
    if (outbox) await compose('up', '-d', 'receiver1');
    if (cluster) { await startNode(2); await waitView([1, 2], 2); }
    if (outbox && cluster) await compose('--profile', 'second-node', 'up', '-d', 'receiver2');
    console.log(`Release fixture ${project}; image ${image}; nodes ${cluster ? 2 : 1}; origin ${origin}`);
    return { base: origin, path: '', project, sql, compose, mailbox: () => readMailbox(compose), logs, waitView, stopNodes, startNode, stop,
      selectNode: node => { if (![1, 2].includes(node)) throw new Error('Unknown fixture node'); selected = node; },
      counts: () => [...counts],
      killNode: async node => { await compose('kill', '-s', 'SIGKILL', `node${node}`); },
      backup: async name => {
        if (!/^[a-z0-9-]+$/.test(name)) throw new Error('Unsafe fixture backup name');
        const directory = path.join(evidence, project);
        await mkdir(directory, { recursive: true });
        await compose('exec', '-T', 'postgres', 'pg_dump', '-U', 'keycloak', '-d', 'keycloak', '-Fc', '-f', `/tmp/${name}.dump`);
        const file = path.join(directory, `${name}.dump`);
        await compose('cp', `postgres:/tmp/${name}.dump`, file);
        const backup = { file, sha256: createHash('sha256').update(await readFile(file)).digest('hex') };
        backups.set(name, backup);
        return backup;
      },
      restore: async name => {
        if (!/^[a-z0-9-]+$/.test(name)) throw new Error('Unsafe fixture backup name');
        const backup = backups.get(name);
        if (!backup || createHash('sha256').update(await readFile(backup.file)).digest('hex') !== backup.sha256) {
          throw new Error('Exported fixture backup failed verification');
        }
        // This database exists only inside this newly created random, unpublished Compose project.
        const { stdout: id } = await compose('ps', '-q', 'postgres');
        const { stdout: label } = await exec('docker', ['inspect', id.trim(), '--format',
          '{{index .Config.Labels "com.docker.compose.project"}}']);
        if (label.trim() !== project || !project.startsWith('idp-release-')) throw new Error('Not the owned fixture database');
        // Restore the verified host recovery artifact, not the original dump left in the container.
        await compose('cp', backup.file, `postgres:/tmp/restored-${name}.dump`);
        await compose('exec', '-T', 'postgres', 'dropdb', '-U', 'keycloak', '--force', 'keycloak');
        await compose('exec', '-T', 'postgres', 'createdb', '-U', 'keycloak', 'keycloak');
        await compose('exec', '-T', 'postgres', 'pg_restore', '-U', 'keycloak', '-d', 'keycloak', '--no-owner', '--exit-on-error', `/tmp/restored-${name}.dump`);
      },
    };
  } catch (error) { await stop(); throw error; }
}

async function ready(base) {
  await poll(async () => {
    try { return (await fetch(`${base}/realms/master/.well-known/openid-configuration`, { signal: AbortSignal.timeout(3000) })).ok; }
    catch { return false; }
  }, 'Keycloak fixture did not become ready', 180_000);
}
async function poll(check, message, timeout) {
  const end = Date.now() + timeout;
  while (!await check()) {
    if (Date.now() > end) throw new Error(message);
    await new Promise(resolve => setTimeout(resolve, 500));
  }
}
async function freePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve)); return port;
}
