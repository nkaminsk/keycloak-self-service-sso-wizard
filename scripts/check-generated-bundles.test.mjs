import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, writeFile, unlink, rm, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const checker = fileURLToPath(new URL('./check-generated-bundles.mjs', import.meta.url));
const base = fileURLToPath(new URL('../target/bundle-check-tests/', import.meta.url));
async function fixture(run) {
  await mkdir(base, { recursive: true });
  const root = await mkdtemp(path.join(base, 'case-'));
  const git = (...args) => execFileSync('git', args, { cwd: root, stdio: 'pipe' });
  try {
    git('init', '--quiet');
    await mkdir(path.join(root, 'bundle/assets'), { recursive: true });
    await writeFile(path.join(root, 'bundle/index.html'), '<script src="assets/app.js"></script>\n');
    await writeFile(path.join(root, 'bundle/assets/app.js'), 'console.log("current");\n');
    git('add', 'bundle');
    const check = () => spawnSync(process.execPath, [checker, 'bundle'], { cwd: root, encoding: 'utf8' });
    await run({ root, git, check });
  } finally {
    const target = await realpath(root), parent = await realpath(base);
    assert.ok(target.startsWith(parent + path.sep));
    await rm(target, { recursive: true, force: true });
  }
}

test('accepts a bundle matching the checked-out index', () => fixture(async ({ check }) => {
  const result = check(); assert.equal(result.status, 0, result.stderr);
}));
test('rejects a changed tracked asset', () => fixture(async ({ root, check }) => {
  await writeFile(path.join(root, 'bundle/assets/app.js'), 'stale build\n');
  const result = check(); assert.equal(result.status, 1); assert.match(result.stdout, /bundle\/assets\/app\.js/);
}));
test('rejects a deleted tracked asset', () => fixture(async ({ root, check }) => {
  await unlink(path.join(root, 'bundle/assets/app.js'));
  const result = check(); assert.equal(result.status, 1); assert.match(result.stdout, /bundle\/assets\/app\.js/);
}));
test('rejects an untracked build asset even when tracked files are unchanged', () => fixture(async ({ root, check }) => {
  await writeFile(path.join(root, 'bundle/assets/uncommitted.js'), 'missing from the published source\n');
  const result = check(); assert.equal(result.status, 1); assert.match(result.stdout, /bundle\/assets\/uncommitted\.js/);
}));
test('accepts deliberately staged build updates', () => fixture(async ({ root, git, check }) => {
  await writeFile(path.join(root, 'bundle/assets/app.js'), 'updated source\n'); git('add', 'bundle');
  const result = check(); assert.equal(result.status, 0, result.stderr);
}));
