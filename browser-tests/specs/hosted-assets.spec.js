import { test, expect } from '../support/fixtures.js';
import { openLink, issuerPanel } from '../support/ui.js';
import { createRequire } from 'node:module';

const playwrightVersion = createRequire(import.meta.url)('@playwright/test/package.json').version;
// WebKit screenshot capture injects a stylesheet while the page is under the CSP check.
test.use({ screenshot: 'off' });

test('served admin and wizard assets obey CSP and remain usable at mobile width', async ({ page, browser, browserName, f }, testInfo) => {
  const platform = await page.evaluate(() => navigator.platform);
  const pinnedWebKit = platform === 'Linux x86_64' && browserName === 'webkit'
    && browser.version() === '27.2' && playwrightVersion === '1.64.1';
  const errors = [], pageErrors = [], failures = [], assets = [];
  let networkOrder = 0;
  let signingIn = true;
  const watch = async p => {
    await p.addInitScript(() => {
      window.__idpCspReports = [];
      document.addEventListener('securitypolicyviolation', event => window.__idpCspReports.push({
        directive: event.effectiveDirective, blocked: event.blockedURI,
        target: event.target?.nodeName, source: event.sourceFile,
        line: event.lineNumber, column: event.columnNumber,
      }));
    });
    p.on('pageerror', error => pageErrors.push(error.message));
    p.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    p.on('requestfailed', request => failures.push({ url: request.url(),
      error: request.failure()?.errorText, order: ++networkOrder, adminSignIn: p === page && signingIn }));
    p.on('response', response => {
      if (response.url().includes('/idp-setup/assets/')) assets.push({ url: response.url(),
        status: response.status(), order: ++networkOrder });
    });
  };
  await watch(page);
  await issuerPanel(page, f);
  signingIn = false;
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByTestId('create-link')).toBeInViewport();
  await page.keyboard.press('Tab');
  if (!pinnedWebKit) await page.screenshot({ path: testInfo.outputPath('admin-mobile.png'), fullPage: true });
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  let violations;
  try {
    const wizard = await context.newPage();
    await watch(wizard);
    await openLink(wizard, await f.issue());
    await expect(wizard.getByTestId('next')).toBeEnabled();
    await wizard.getByRole('link', { name: 'Skip to content' }).focus();
    await wizard.keyboard.press('Enter');
    await expect(wizard.locator('#main-content')).toBeFocused();
    if (!pinnedWebKit) await wizard.screenshot({ path: testInfo.outputPath('wizard-mobile.png'), fullPage: true });
    expect(assets.length).toBeGreaterThanOrEqual(4);
    expect(assets.every(asset => asset.status === 200)).toBe(true);
    // Native login can cancel the pre-auth document's CSS request. It must subsequently load
    // successfully, and both final documents must expose applied stylesheets. Any other failure
    // remains fatal; this does not excuse an absent/blocked asset or an HTTP error response.
    const unrecovered = failures.filter(failure => {
      const recoveredStyle = browserName === 'webkit' && failure.error === 'Load request cancelled'
        && /\/idp-setup\/assets\/[^/]+\.css$/.test(new URL(failure.url).pathname)
        && assets.some(asset => asset.url === failure.url && asset.status === 200 && asset.order > failure.order);
      // Firefox can cancel these native login fonts when submitting the form. Neither extension page serves them.
      const nativeLoginFontAbort = browserName === 'firefox' && failure.error === 'NS_BINDING_ABORTED'
        && failure.adminSignIn && failure.url.startsWith(f.base + '/')
        && /^\/resources\/[^/]+\/common\/keycloak\/vendor\/patternfly-v5\/assets\/fonts\/(RedHatDisplay|RedHatText)\/\1-Medium\.woff2$/
          .test(failure.url.slice(f.base.length));
      return !recoveredStyle && !nativeLoginFontAbort;
    });
    expect(unrecovered).toEqual([]);
    for (const surface of [page, wizard]) {
      const styles = await surface.evaluate(() => Array.from(window.document.styleSheets)
        .filter(sheet => sheet.href?.includes('/idp-setup/assets/')).map(sheet => ({
          rules: sheet.cssRules.length, enabled: !sheet.disabled && matchMedia(sheet.media.mediaText || 'all').matches,
        })));
      expect(styles.length).toBeGreaterThan(0);
      expect(styles.every(sheet => sheet.rules > 0 && sheet.enabled)).toBe(true);
    }
    violations = (await Promise.all([page, wizard].map(p => p.evaluate(() => window.__idpCspReports)))).flat();
  } finally { await context.close(); }
  expect(pageErrors).toEqual([]);
  const webkitStyleError = "Refused to apply a stylesheet because its hash, its nonce, or 'unsafe-inline' does not appear in the style-src directive of the Content Security Policy.";
  // This pinned WebKit can report the same native select violation on the document
  // when the select is detached. Require a select report from the same call site.
  const selectReports = violations.filter(event => event.target === 'SELECT');
  if (pinnedWebKit && errors.length > 0 && errors.every(error => error === webkitStyleError)
      && errors.length === violations.length && violations.every(event =>
        event.directive === 'style-src-attr' && event.blocked === 'inline'
        && event.source.startsWith(f.base + '/') && /\/idp-setup\/assets\/[^/]+\.js$/.test(event.source)
        && (event.target === 'SELECT' || (event.target === '#document' && event.line > 0 && event.column > 0
          && selectReports.some(select => select.source === event.source
            && select.line === event.line && select.column === event.column))))) {
    const issue = 'https://github.com/microsoft/playwright/issues/43416';
    await testInfo.attach('webkit-upstream-csp.json', { contentType: 'application/json',
      body: Buffer.from(JSON.stringify({ playwrightVersion, webkit: browser.version(), issue, errors, violations }, null, 2)) });
    testInfo.annotations.push({ type: 'upstream-webkit', description: issue });
    testInfo.fail(true, issue);
  }
  expect(errors).toEqual([]);
  expect(violations).toEqual([]);
});
