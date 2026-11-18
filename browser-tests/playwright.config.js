import { defineConfig } from '@playwright/test';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const reportFile = process.env.PLAYWRIGHT_JSON_OUTPUT_FILE
  ? resolve(process.env.PLAYWRIGHT_JSON_OUTPUT_FILE)
  : fileURLToPath(new URL('test-results/results.json', import.meta.url));

export default defineConfig({
  testDir: './specs', fullyParallel: false, workers: 1, retries: 0,
  timeout: 120_000, expect: { timeout: 15_000 },
  reporter: [['list'], ['html', { open: 'never' }], ['json', { outputFile: reportFile }],
    ['./support/summarize-results.mjs', { reportFile }]],
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } },
    { name: 'firefox', grepInvert: /@server\b/, use: { browserName: 'firefox' } },
    { name: 'webkit', grepInvert: /@server\b/, use: { browserName: 'webkit',
      ...(process.env.IDP_WEBKIT_WS_ENDPOINT ? { connectOptions: {
        wsEndpoint: process.env.IDP_WEBKIT_WS_ENDPOINT, exposeNetwork: '<loopback>',
      } } : {}),
    } }],
  use: { headless: true, viewport: { width: 1440, height: 1000 },
    ignoreHTTPSErrors: process.env.IDP_BROWSER_TLS === '1',
    trace: 'retain-on-failure', screenshot: 'only-on-failure', actionTimeout: 15_000 },
});
