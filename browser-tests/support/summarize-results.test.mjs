import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const cli = require.resolve('@playwright/test/cli');
const reporter = fileURLToPath(new URL('./summarize-results.mjs', import.meta.url));

test('only a first-attempt success qualifies a Playwright run', t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sso-reporter-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const report = path.join(dir, 'result.json');
  writeFileSync(path.join(dir, 'playwright.config.cjs'), `module.exports = { workers: 1, retries: 1,
    reporter: [['json', { outputFile: ${JSON.stringify(report)} }], [${JSON.stringify(reporter)}, { reportFile: ${JSON.stringify(report)} }]] };`);
  writeFileSync(path.join(dir, 'qualification.spec.cjs'), `
    const { test, expect } = require(${JSON.stringify(require.resolve('@playwright/test'))});
    test('clean', () => expect(2 + 2).toBe(4));
    test.skip('skipped', () => {});
    test.fail('expected failure', () => expect(2 + 2).toBe(5));
    test('flaky', ({}, info) => expect(info.retry).toBe(1));
  `);
  for (const [title, status] of [['clean', 0], ['skipped', 1], ['expected failure', 1], ['flaky', 1]]) {
    const result = spawnSync(process.execPath, [cli, 'test', '--grep', title], {
      cwd: dir, encoding: 'utf8', env: { ...process.env, GITHUB_STEP_SUMMARY: '', PLAYWRIGHT_JSON_OUTPUT_FILE: report }, timeout: 60000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, status, title + ': ' + result.stdout + result.stderr);
    assert.match(result.stdout + result.stderr, status === 0 ? /1 passed on the first run/ : /skipped or marked|flaky/);
  }
});
