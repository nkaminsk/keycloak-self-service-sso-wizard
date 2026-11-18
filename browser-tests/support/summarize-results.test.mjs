import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const reporter = fileURLToPath(new URL('./summarize-results.mjs', import.meta.url));
const cli = path.resolve(path.dirname(require.resolve('playwright/package.json')), require('playwright/package.json').bin.playwright);

test('the Playwright CLI and combined reports distinguish clean CSP, qualified failure and other errors', t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'idp-qualification-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const hosted = readFileSync(new URL('../specs/hosted-assets.spec.js', import.meta.url), 'utf8').split(/\r?\n/);
  const guard = hosted.findIndex(line => line.startsWith('  const webkitStyleError = '));
  assert(guard > 0);
  // Feed the production verdict block synthetic browser observations. Keep its source
  // locations so that the real Playwright JSON reporter can attribute the assertion.
  const setup = [
    `const { test, expect } = require(${JSON.stringify(require.resolve('@playwright/test'))});`,
    'const mode = process.env.CSP_TEST_MODE;',
    'test.afterEach(() => { if (mode === "teardown") throw Error("fixture teardown failed"); });',
    'test("served admin and wizard assets obey CSP and remain usable at mobile width", async ({}, testInfo) => {',
    '  const pinnedWebKit = true, playwrightVersion = "1.64.1", browser = { version: () => "27.2" };',
    '  const f = { base: "https://example.test" };',
    '  const violations = mode === "clean" ? [] : [{ directive: "style-src-attr", blocked: "inline", target: "SELECT", source: f.base + "/idp-setup/assets/example.js" }];',
    '  const errors = violations.map(() => "Refused to apply a stylesheet because its hash, its nonce, or \'unsafe-inline\' does not appear in the style-src directive of the Content Security Policy.");',
    '  if (mode === "other") errors.push("unrelated failure");',
  ];
  writeFileSync(path.join(dir, 'hosted-assets.spec.js'), [...setup, ...Array(guard - setup.length).fill(''), ...hosted.slice(guard)].join('\n'));
  const config = path.join(dir, 'playwright.config.cjs');
  writeFileSync(config, `module.exports = { testDir: __dirname, workers: 1, projects: [{ name: 'webkit' }],
    reporter: [['json', { outputFile: process.env.PLAYWRIGHT_JSON_OUTPUT_FILE }],
      [${JSON.stringify(reporter)}, { reportFile: process.env.PLAYWRIGHT_JSON_OUTPUT_FILE }]] };`);

  function run(args, env = {}) {
    const result = spawnSync(process.execPath, args, { cwd: dir, encoding: 'utf8',
      env: { ...process.env, GITHUB_STEP_SUMMARY: '', ...env }, timeout: 60_000 });
    assert.ifError(result.error);
    return { status: result.status, output: result.stdout + result.stderr };
  }
  for (const [mode, status, expectedOutput] of [
    ['clean', 0, /1 actually passed; 0 known/],
    ['known', 0, /0 actually passed; 1 known/],
    ['other', 1, /unexpected/],
    ['teardown', 1, /teardown or second assertion error/],
  ]) {
    const result = run([cli, 'test', '--config', config], {
      CSP_TEST_MODE: mode, PLAYWRIGHT_JSON_OUTPUT_FILE: path.join(dir, mode + '.json'),
    });
    assert.equal(result.status, status, result.output);
    assert.match(result.output, expectedOutput);
  }
  const combined = run([reporter, 'clean.json', 'known.json']);
  assert.equal(combined.status, 0, combined.output);
  assert.match(combined.output, /All reports: 1 actually passed; 1 known/);
  assert.equal(run([reporter, 'clean.json', 'teardown.json']).status, 1);
  const historical = JSON.parse(readFileSync(path.join(dir, 'clean.json'), 'utf8'));
  historical.suites[0].specs[0].tests[0].annotations.push({ type: 'upstream-webkit', description: 'https://github.com/microsoft/playwright/issues/43416' });
  writeFileSync(path.join(dir, 'annotated-pass.json'), JSON.stringify(historical));
  const annotatedPass = run([reporter, 'annotated-pass.json']);
  assert.equal(annotatedPass.status, 1);
  assert.match(annotatedPass.output, /known CSP failure cannot be counted as a pass/);
});
