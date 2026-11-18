// Playwright counts an expected failure as "passed" in its terminal summary.
// Publish actual outcomes and reject any extra error hidden by that annotation.
import { appendFileSync, readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const issue = 'https://github.com/microsoft/playwright/issues/43416';
const sourceLines = readFileSync(new URL('../specs/hosted-assets.spec.js', import.meta.url), 'utf8').split(/\r?\n/);
const finalAssertionLine = sourceLines.findIndex(line => line.trim() === 'expect(errors).toEqual([]);') + 1;
assert(finalAssertionLine > 0, 'The known-failure guard must identify the final zero-console-errors assertion');

function summarize(file) {
  const report = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(report.errors.length, 0, `${file}: infrastructure errors`);
  const totals = { passed: 0, upstreamExpectedFailures: 0, skipped: 0 };
  function visit(suite) {
    for (const spec of suite.specs ?? []) for (const test of spec.tests ?? []) {
      assert(!['unexpected', 'flaky'].includes(test.status), `${file}: ${spec.title}: ${test.status}`);
      if (test.annotations.some(annotation => annotation.type === 'upstream-webkit'))
        assert.equal(test.expectedStatus, 'failed', 'A known CSP failure cannot be counted as a pass');
      if (test.status === 'skipped') { totals.skipped++; continue; }
      assert.equal(test.results.length, 1, `${file}: unexpected retry or missing execution`);
      const result = test.results[0];
      if (test.expectedStatus === 'failed') {
        assert.equal(test.projectName, 'webkit');
        assert.equal(spec.file, 'hosted-assets.spec.js');
        assert.equal(spec.title, 'served admin and wizard assets obey CSP and remain usable at mobile width');
        assert(test.annotations.some(annotation => annotation.type === 'upstream-webkit' && annotation.description === issue));
        assert.equal(result.status, 'failed');
        assert.equal(result.errors.length, 1, 'An expected failure must not conceal a teardown or second assertion error');
        assert.equal(result.errors[0].location?.line, finalAssertionLine);
        assert.match(result.errors[0].location?.file ?? '', /[\\/]hosted-assets\.spec\.js$/);
        totals.upstreamExpectedFailures++;
      } else {
        assert.equal(test.expectedStatus, 'passed');
        assert.equal(result.status, 'passed');
        assert.equal(result.errors.length, 0);
        totals.passed++;
      }
    }
    for (const child of suite.suites ?? []) visit(child);
  }
  for (const suite of report.suites) visit(suite);
  assert(totals.passed + totals.upstreamExpectedFailures > 0, `${file}: no executed cases`);
  assert(totals.upstreamExpectedFailures <= 1, `${file}: more than the one known upstream failure`);
  printSummary(file, totals);
  return totals;
}

function printSummary(label, totals) {
  const known = totals.upstreamExpectedFailures;
  const summary = `${label}: ${totals.passed} actually passed; ${known} known upstream CSP failure${known === 1 ? '' : 's'}; ${totals.skipped} skipped.`;
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,
    `${summary}\n\n${totals.upstreamExpectedFailures ? `WebKit CSP qualification remains open: ${issue}\n\n` : ''}`);
}

// The JSON reporter writes first. Playwright otherwise accepts an expected assertion
// failure even if a fixture teardown in the same test failed independently.
export default class QualificationReporter {
  constructor({ reportFile }) { this.reportFile = reportFile; }
  onTestEnd() { this.executed = true; }
  printsToStdio() { return true; }
  async onEnd() {
    if (!this.executed) return; // --list does not run tests.
    try {
      summarize(this.reportFile);
    } catch (error) {
      console.error(error.message);
      return { status: 'failed' };
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2);
  assert(files.length, 'Usage: node support/summarize-results.mjs <Playwright results.json> [...]');
  const combined = { passed: 0, upstreamExpectedFailures: 0, skipped: 0 };
  for (const file of files) {
    const totals = summarize(file);
    for (const key of Object.keys(combined)) combined[key] += totals[key];
  }
  if (files.length > 1) printSummary('All reports', combined);
}
