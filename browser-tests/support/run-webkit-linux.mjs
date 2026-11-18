// Keep fixture/test processes on the host; run only the browser in an owned Linux container.
// https://playwright.dev/docs/docker#remote-connection
// https://playwright.dev/docs/api/class-browsertype#browser-type-connect-option-expose-network
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { webkit } from '@playwright/test';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const version = '1.64.1';
const image = `mcr.microsoft.com/playwright:v${version}-noble`;
const cwd = fileURLToPath(new URL('..', import.meta.url));
const name = `idp-webkit-linux-${randomUUID().slice(0, 12)}`;
const suppliedArgs = process.argv.slice(2).filter((arg, index) => !(index === 0 && arg === '--'));
const smoke = suppliedArgs.length === 1 && suppliedArgs[0] === '--smoke';
const testArgs = suppliedArgs.some(arg => arg === '--project' || arg.startsWith('--project='))
  ? suppliedArgs : ['--project=webkit', ...suppliedArgs];
let activeChild, interrupted, attemptedContainer = false, cleanupPromise;

function run(command, args, { inherit = false, env = process.env, timeout = 600_000 } = {}) {
  return new Promise((resolve, reject) => {
    if (interrupted) return reject(new Error(`Interrupted by ${interrupted}`));
    const child = spawn(command, args, { cwd, env, shell: false, windowsHide: true,
      stdio: inherit ? 'inherit' : ['ignore', 'pipe', 'pipe'] });
    activeChild = child;
    let stdout = '', stderr = '', timedOut = false;
    if (!inherit) {
      child.stdout.on('data', data => { stdout += data; });
      child.stderr.on('data', data => { stderr += data; });
    }
    const timer = timeout == null ? undefined : setTimeout(() => { timedOut = true; child.kill('SIGTERM'); }, timeout);
    child.once('error', error => { clearTimeout(timer); if (activeChild === child) activeChild = undefined; reject(error); });
    child.once('close', (code, signal) => {
      clearTimeout(timer); if (activeChild === child) activeChild = undefined;
      if (timedOut) reject(new Error(`${command} timed out`));
      else resolve({ code: code ?? (signal ? 1 : 0), stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}
async function docker(args, options) {
  const result = await run('docker', args, options);
  if (result.code !== 0) throw new Error(`docker ${args[0]} failed (${result.code}): ${result.stderr || result.stdout}`);
  return result.stdout;
}
async function cleanup() {
  if (!attemptedContainer) return;
  cleanupPromise ??= new Promise(resolve => {
    // The random owned name is the only container this helper ever removes.
    const child = spawn('docker', ['rm', '--force', name], { cwd, windowsHide: true,
      shell: false, stdio: ['ignore', 'ignore', 'pipe'] });
    let error = '';
    child.stderr.on('data', data => { error += data; });
    child.once('error', problem => { console.error(`[Linux WebKit] Cleanup failed for ${name}: ${problem.message}`); resolve(); });
    child.once('exit', code => {
      if (code !== 0 && !error.includes('No such container')) console.error(`[Linux WebKit] Cleanup failed for ${name}: ${error.trim()}`);
      else console.log(`[Linux WebKit] Removed owned runner ${name}`);
      resolve();
    });
  });
  return cleanupPromise;
}
const onSignal = signal => {
  if (interrupted) return;
  interrupted = signal;
  process.exitCode = signal === 'SIGINT' ? 130 : 143;
  // Let the main finally remove this runner after the child has terminated.
  activeChild?.kill('SIGTERM');
};
const signalHandlers = new Map(['SIGINT', 'SIGTERM', ...(process.platform === 'win32' ? ['SIGBREAK'] : [])]
  .map(signal => [signal, () => onSignal(signal)]));
for (const [signal, handler] of signalHandlers) process.on(signal, handler);

async function connect(endpoint) {
  const deadline = Date.now() + 180_000;
  let lastError;
  while (Date.now() < deadline && !interrupted) {
    try { return await webkit.connect(endpoint, { exposeNetwork: '<loopback>', timeout: 2000 }); }
    catch (error) { lastError = error; await new Promise(resolve => setTimeout(resolve, 250)); }
  }
  if (interrupted) throw new Error(`Interrupted by ${interrupted}`);
  const logs = await docker(['logs', '--tail', '25', name]).catch(() => 'Runner logs unavailable.');
  throw new Error(`Linux browser server did not become ready: ${lastError?.message}\n${logs}`);
}

async function cookieSmoke(endpoint) {
  const server = createServer((_request, response) => {
    response.setHeader('Set-Cookie', 'fixture_lax=synthetic; Path=/; HttpOnly; SameSite=Lax');
    response.end('<h1>Owned cookie fixture</h1>');
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  try {
    for (const platform of [...(process.platform === 'win32' ? ['native-windows'] : []), 'container-linux']) {
      const browser = platform === 'native-windows' ? await webkit.launch({ headless: true }) : await connect(endpoint);
      try {
        const page = await browser.newPage();
        const response = await page.goto(`http://localhost:${server.address().port}/`);
        const raw = await response.headerValues('set-cookie');
        const cookie = (await page.context().cookies()).find(item => item.name === 'fixture_lax');
        assert(raw.some(value => /;\s*HttpOnly\b/i.test(value) && /;\s*SameSite=Lax\b/i.test(value)));
        assert.equal(cookie?.httpOnly, true);
        assert.equal(await page.evaluate(() => document.cookie), '');
        const { value: _secret, ...metadata } = cookie;
        console.log(JSON.stringify({ platform, browserVersion: browser.version(),
          rawSetCookie: raw.map(value => value.replace(/^[^;]+/, 'fixture_lax=<redacted>')), cookie: metadata }));
        if (platform === 'container-linux') assert.equal(cookie.sameSite, 'Lax');
      } finally { await browser.close(); }
    }
    console.log('[Linux WebKit] PASS: tunneled host-localhost cookie smoke; Linux retains SameSite=Lax and HttpOnly.');
  } finally { await new Promise(resolve => server.close(resolve)); }
}

try {
  for (const packageName of ['@playwright/test', 'playwright']) {
    const installed = require(`${packageName}/package.json`).version;
    if (installed !== version) throw new Error(`This runner requires ${packageName}@${version}; installed ${installed}. Update the pinned image and runner together.`);
  }
  console.log(`[Linux WebKit] Playwright ${version}; official runner ${image}`);
  // Pull before attempting a container, so an interrupted image download cannot leave a runner.
  const existing = await run('docker', ['image', 'inspect', image, '--format', '{{.Id}}']);
  if (existing.code !== 0) await docker(['pull', image], { inherit: true });
  attemptedContainer = true;
  await docker(['run', '--detach', '--rm', '--init', '--name', name,
    '--publish', '127.0.0.1::3000', '--workdir', '/home/pwuser', '--user', 'pwuser', image,
    'npx', '-y', `playwright@${version}`, 'run-server', '--port', '3000', '--host', '0.0.0.0']);
  const actualImage = await docker(['inspect', name, '--format', '{{.Image}}']);
  const binding = await docker(['port', name, '3000/tcp']);
  const match = /^127\.0\.0\.1:(\d+)$/.exec(binding);
  if (!match) throw new Error(`Unexpected browser-server binding: ${binding}`);
  const endpoint = `ws://127.0.0.1:${match[1]}/`;
  console.log(`[Linux WebKit] Running image ${actualImage}; endpoint ${endpoint}; loopback tunnel only.`);
  const browser = await connect(endpoint);
  try {
    const page = await browser.newPage();
    console.log(`[Linux WebKit] Browser WebKit ${browser.version()}; platform ${await page.evaluate(() => navigator.platform)}`);
  } finally { await browser.close(); }
  if (smoke) await cookieSmoke(endpoint);
  else {
    console.log(`[Linux WebKit] Running the existing host test suite; cookie assertions are unchanged.`);
    const cli = path.resolve(path.dirname(require.resolve('playwright/package.json')), require('playwright/package.json').bin.playwright);
    const result = await run(process.execPath, [cli, 'test', ...testArgs], {
      // Playwright owns test and fixture timeouts so it can run teardown and write its report.
      inherit: true, timeout: null, env: { ...process.env, IDP_WEBKIT_WS_ENDPOINT: endpoint },
    });
    process.exitCode = interrupted ? process.exitCode : result.code;
  }
} catch (error) {
  console.error(`[Linux WebKit] ${error.message}`);
  if (!interrupted) process.exitCode = 1;
} finally {
  await cleanup();
  for (const [signal, handler] of signalHandlers) process.off(signal, handler);
}
