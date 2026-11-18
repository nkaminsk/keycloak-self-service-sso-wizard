import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './release-tests', workers: 1, fullyParallel: false, retries: 0,
  timeout: 300_000, expect: { timeout: 20_000 },
  outputDir: '../target/release-validation/playwright-results',
  reporter: [['list'], ['json', { outputFile: '../target/release-validation/playwright-results/results.json' }]],
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } },
    { name: 'firefox', grepInvert: /@server\b/, use: { browserName: 'firefox' } },
    { name: 'webkit', grepInvert: /@server\b/, use: { browserName: 'webkit',
      ...(process.env.IDP_WEBKIT_WS_ENDPOINT ? { connectOptions: {
        wsEndpoint: process.env.IDP_WEBKIT_WS_ENDPOINT, exposeNetwork: '<loopback>',
      } } : {}),
    } }],
  use: { headless: true, actionTimeout: 20_000,
    viewport: { width: 1440, height: 1000 }, trace: 'retain-on-failure', screenshot: 'only-on-failure' },
});
