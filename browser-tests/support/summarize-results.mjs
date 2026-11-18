import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

function summarize(file) {
  const report = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(report.errors.length, 0, file + ': infrastructure errors');
  let passed = 0;
  function visit(suite) {
    for (const spec of suite.specs ?? []) for (const test of spec.tests) {
      const label = test.projectName + ' — ' + spec.title;
      assert.equal(test.expectedStatus, 'passed', label + ': case was skipped or marked as an expected failure');
      assert.equal(test.status, 'expected', label + ': ' + test.status);
      assert.equal(test.results.length, 1, label + ': unexpected retry or missing execution');
      assert.equal(test.results[0].status, 'passed', label);
      assert.equal(test.results[0].errors.length, 0, label + ': test or teardown error');
      passed++;
    }
    for (const child of suite.suites ?? []) visit(child);
  }
  report.suites.forEach(visit);
  assert(passed > 0, file + ': no executed cases');
  const message = `${file}: ${passed} passed on the first run.`;
  console.log(message);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, message + '\n\n');
  return passed;
}

export default class QualificationReporter {
  constructor({ reportFile }) { this.reportFile = reportFile; }
  onTestEnd() { this.executed = true; }
  printsToStdio() { return true; }
  onEnd() {
    if (!this.executed) return; // Listing tests does not execute them.
    try { summarize(this.reportFile); }
    catch (error) { console.error(error.message); return { status: 'failed' }; }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2);
  assert(files.length, 'Pass one or more Playwright JSON reports');
  const total = files.map(summarize).reduce((a, b) => a + b, 0);
  if (files.length > 1) console.log(`All reports: ${total} passed on the first run.`);
}
