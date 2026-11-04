import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const generator = fileURLToPath(new URL('./write-ui-notices.mjs', import.meta.url));

async function fixture(run) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'idp-ui-notices-'));
  const packages = { '': { name: 'fixture-ui', version: '1.0.0' } };
  async function installed(location, name, version, files = {}, extra = {}) {
    packages[location] = { name, version, license: 'MIT', ...extra };
    const directory = path.join(root, location);
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, 'package.json'), JSON.stringify({ name, version }));
    for (const [file, text] of Object.entries(files)) {
      await mkdir(path.dirname(path.join(directory, file)), { recursive: true });
      await writeFile(path.join(directory, file), text);
    }
  }
  const output = path.join(root, 'notices.txt');
  async function generate() {
    await writeFile(path.join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages }));
    return spawnSync(process.execPath, [generator, root, output], { encoding: 'utf8' });
  }
  try {
    await run({ root, packages, installed, output, generate });
  } finally {
    const target = await realpath(root), parent = await realpath(os.tmpdir());
    assert.ok(target.startsWith(parent + path.sep));
    await rm(target, { recursive: true, force: true });
  }
}

test('writes complete production and vendored notices deterministically without reading dev packages', () => fixture(async f => {
  await f.installed('node_modules/widget', 'widget', '2.3.4', {
    LICENSE: 'Copyright Widget\r\nPermission in full.\r\n',
    'src/vendor/NOTICE.txt': 'Upstream attribution\r\n',
    'src/vendor/LICENSE.md': 'Vendor permission in full.\n',
  });
  f.packages['node_modules/dev-only'] = { version: '9.0.0', dev: true };
  const first = await f.generate();
  assert.equal(first.status, 0, first.stderr);
  const content = await readFile(f.output, 'utf8');
  assert.match(content, /widget@2\.3\.4/);
  assert.ok(content.includes('Copyright Widget\nPermission in full.\n'));
  assert.ok(content.includes('Upstream attribution\n'));
  assert.ok(content.includes('Vendor permission in full.\n'));
  assert.ok(!content.includes('dev-only'));
  assert.ok(!content.includes('\r'));
  const second = await f.generate();
  assert.equal(second.status, 0, second.stderr);
  assert.equal(await readFile(f.output, 'utf8'), content);
}));

test('fails rather than publish a production package with only an attribution notice', () => fixture(async f => {
  await f.installed('node_modules/missing', 'missing', '1.2.3', { NOTICE: 'Attribution only\n' });
  const result = await f.generate();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /missing@1\.2\.3.*license/i);
  await assert.rejects(readFile(f.output), { code: 'ENOENT' });
}));

test('deduplicates identical installed copies while retaining different versions and copyright files', () => fixture(async f => {
  await f.installed('node_modules/lib', 'lib', '1.0.0', { COPYING: 'Lib version one\n' });
  await f.installed('node_modules/parent/node_modules/lib', 'lib', '1.0.0', { COPYING: 'Lib version one\n' });
  await f.installed('node_modules/other/node_modules/lib', 'lib', '2.0.0', {
    'LICENSE.txt': 'Lib version two\n', 'CopyrightNotice.txt': 'Lib attribution\n',
  });
  const result = await f.generate();
  assert.equal(result.status, 0, result.stderr);
  const content = await readFile(f.output, 'utf8');
  assert.equal(content.split('Lib version one\n').length - 1, 1);
  assert.ok(content.includes('lib@1.0.0'));
  assert.ok(content.includes('lib@2.0.0'));
  assert.ok(content.includes('Lib version two\n'));
  assert.ok(content.includes('Lib attribution\n'));
}));

test('rejects installed dependency versions that disagree with the lockfile', () => fixture(async f => {
  await f.installed('node_modules/stale', 'stale', '1.0.0', { LICENSE: 'Permission\n' });
  f.packages['node_modules/stale'].version = '2.0.0';
  const result = await f.generate();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /stale.*2\.0\.0.*1\.0\.0/);
}));
