import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { defineConfig } from '../../../browser-tests/node_modules/@playwright/test/index.mjs';
const evidence = process.env.SCIM_BROWSER_RESULTS || fileURLToPath(new URL('../../../target/scim-addon-work/native-results/', import.meta.url));
export default defineConfig({
 testDir: '.', testMatch: '*.spec.js', fullyParallel: false, workers: 1, retries: 0,
 timeout: 180_000, expect: { timeout: 20_000 },
 outputDir: evidence,
 reporter: [['list'], ['json', { outputFile: path.join(evidence, 'results.json') }]],
 projects: [
  ...['addon', 'both'].flatMap(mode => ['chromium', 'firefox'].map(browserName => ({ name: `${mode}-${browserName}`, metadata: { mode, database: 'postgres' }, ...(browserName === 'firefox' ? { grepInvert: /@server\b/ } : {}), use: { browserName } }))),
  ...['addon', 'both'].flatMap(mode => ['chromium', 'firefox'].map(browserName => ({ name: `${mode}-auth-${browserName}`, grep: /native owner callback|native owner SPA/, metadata: { mode, database: 'postgres', relativePath: '/auth' }, use: { browserName } }))),
  { name: 'core-isolation', grep: /native installation/, metadata: { mode: 'core', database: 'postgres' }, use: { browserName: 'chromium' } },
  ...(process.env.SCIM_BROWSER_SCALE === '1' ? [{
   name: 'directory-scale', testMatch: 'directory-scale.spec.mjs', metadata: { mode: 'both', database: 'postgres' },
  }] : []),
  ...(process.env.SCIM_BROWSER_MYSQL === '1' ? [{ name: 'addon-mysql', metadata: { mode: 'addon', database: 'mysql' }, use: { browserName: 'chromium' }, grep: /native capacity|native directory pages|native role-bearing default/ }] : []),
 ],
 use: { headless: true, viewport: { width: 1440, height: 1000 }, trace: 'off', screenshot: 'off', actionTimeout: 20_000 },
});
