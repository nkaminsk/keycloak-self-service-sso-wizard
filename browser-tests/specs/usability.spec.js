import { test, expect } from '../support/fixtures.js';
import { issuerPanel, openLink } from '../support/ui.js';

async function usableHelp(page, name) {
  const button = page.getByRole('button', { name, exact: true });
  await expect(button).toHaveAttribute('type', 'button');
  const glyph = await button.locator('span[aria-hidden="true"]').boundingBox();
  expect(glyph.width).toBeLessThanOrEqual(18.5);
  expect(glyph.height).toBeLessThanOrEqual(18.5);
  await button.focus();
  await expect(button).toHaveAttribute('aria-expanded', 'true');
  await expect(page.getByRole('tooltip')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('tooltip')).toHaveCount(0);
  await expect(button).toBeFocused();
  await button.click();
  await expect(page.getByRole('tooltip')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('tooltip')).toHaveCount(0);
}

test('owner forms keep scoped help and controls usable on narrow screens', async ({ page, f }) => {
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  await usableHelp(page, 'About saved profile versions');
  await page.getByRole('button', { name: 'New profile', exact: true }).click();
  await expect(page.getByRole('textbox', { name: 'Profile name', exact: true })).toBeVisible();
  await expect(page.getByText(/Google Workspace/)).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await usableHelp(page, 'About OIDC client authentication');
  await expect(page.getByRole('dialog', { name: 'New profile', exact: true })
    .getByRole('button', { name: 'Save profile', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
});

test('new and existing connection modes keep the dialog controls in place', async ({ page, f }) => {
  const alias = 'stable-dialog-oidc';
  await f.call(`/admin/realms/${f.realm}/identity-provider/instances`, { method: 'POST', status: 201,
    // The native owner explicitly permits this fixture connection's delegated update links.
    data: { alias, providerId: 'oidc', enabled: true,
      config: { ...f.oidc, 'kc.setup.delegated-updates': 'true' } } });
  await f.call(`/admin/realms/${f.realm}/organizations/${f.org.id}/identity-providers`, {
    method: 'POST', status: 204, data: alias,
  });
  await issuerPanel(page, f);
  await page.getByTestId('create-link').click();
  const dialog = page.getByRole('dialog', { name: 'Create setup link', exact: true });
  const newMode = dialog.getByRole('radio', { name: 'Set up a new connection', exact: true });
  const updateMode = dialog.getByRole('radio', { name: 'Update an existing connection', exact: true });
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 1000 });
    await newMode.check();
    await expect(dialog.getByRole('checkbox', { name: 'Require two successful sign-in tests', exact: true })).toBeInViewport();
    await expect(dialog.getByText(/Requires two fresh sign-ins/)).toHaveCount(0);
    await usableHelp(page, 'About two successful sign-in tests');
    expect(await dialog.locator('.sso-link-purpose').evaluate(el => getComputedStyle(el).borderTopWidth)).toBe('0px');
    const original = await dialog.boundingBox();
    const originalControl = await newMode.boundingBox();
    for (const mode of [updateMode, newMode, updateMode, newMode]) {
      await mode.check();
      if (mode === updateMode) {
        await dialog.getByRole('combobox', { name: 'Find connections in', exact: true }).selectOption(f.org.id);
        await expect(dialog.getByRole('combobox', { name: 'Existing connection', exact: true })).toBeEnabled();
      } else {
        await expect(dialog.getByRole('heading', { name: /standard rules/ })).toBeVisible();
      }
      const current = await dialog.boundingBox();
      const currentControl = await newMode.boundingBox();
      expect(Math.abs(current.y - original.y)).toBeLessThanOrEqual(1);
      expect(Math.abs(current.height - original.height)).toBeLessThanOrEqual(1);
      expect(Math.abs(currentControl.y - originalControl.y)).toBeLessThanOrEqual(1);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
    }
  }
});

test('a phone reader can see the sign-in verdict and open the complete screenshot from the shipped guide', async ({ page, f }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  for (const protocol of ['oidc', 'saml']) {
    await page.goto(`${f.admin}?guide=1#${protocol}-setup`);
    const verdict = page.getByRole('img', { name: /two sign-ins returned the same user ID/i });
    await verdict.scrollIntoViewIfNeeded();
    await verdict.evaluate(image => image.decode());
    const full = verdict.locator('xpath=ancestor::a').first();
    const fullUrl = await full.getAttribute('href');
    const size = await verdict.evaluate(image => ({
      source: image.currentSrc, display: image.getBoundingClientRect().width, intrinsic: image.naturalWidth,
    }));
    expect(size.source).not.toBe(fullUrl);
    expect(size.display).toBeGreaterThan(size.intrinsic * 0.70);
    const image = await page.request.get(fullUrl);
    expect(image.ok()).toBe(true);
    expect(image.headers()['content-type']).toMatch(/^image\/png/);
  }
  await page.goto(`${f.admin}?guide=1#create-a-link`);
  const receipt = page.getByRole('img', { name: 'The returning recipient sees a provisioning receipt' });
  await receipt.scrollIntoViewIfNeeded();
  await receipt.evaluate(image => image.decode());
  await expect(page.getByRole('heading', { name: 'Offer SCIM for one directory' })).toBeVisible();
});

test('guide teaches the minimal API without an administrator login', async ({ page, f }) => {
  await page.goto(`${f.admin}?guide=1#start`);
  await expect(page.getByRole('heading', { name: 'Start here', exact: true })).toBeVisible();
  const topics = page.getByRole('navigation', { name: 'Guide topics' });
  await topics.getByRole('link', { name: 'API', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'API', exact: true })).toBeVisible();
  const creationExample = page.locator('.guide-code:visible').filter({ hasText: 'curl --request POST' }).first();
  await expect(creationExample).toBeVisible();
  await expect(creationExample).toContainText('"organizationIds"');
  const tokenInstructions = page.locator('details').filter({ has: page.getByText('Get a backend access token', { exact: true }) });
  await expect(tokenInstructions).not.toHaveAttribute('open', '');
  await tokenInstructions.locator('summary').click();
  await expect(tokenInstructions.locator('.guide-code')).toBeVisible();
  await expect(tokenInstructions.locator('.guide-code')).toContainText('grant_type=client_credentials');
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Start here', exact: true })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await topics.getByRole('link', { name: 'After setup', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'After setup', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
});

test('organization ID alone creates a scoped link through the API', { tag: '@server' }, async ({ f }) => {
  const link = await f.call(f.links, { method: 'POST', status: 201, token: f.delegatedToken,
    data: { organizationId: f.org.id } });
  expect(link.organizationId).toBe(f.org.id);
  expect(link.purpose).toBe('CREATE');
  expect(link.allowedProviderTypes.sort()).toEqual(['oidc', 'saml']);
  expect(link.setupUrl).toContain(`/realms/${f.realm}/idp-setup`);
});

test('desktop panels keep headings and navigation inside consistent gutters', async ({ page, f }) => {
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  for (const width of [1440, 1920, 2560, 390]) {
    await page.setViewportSize({ width, height: 1000 });
    const panel = await page.locator('.sso-sheet').boundingBox();
    const navigation = await page.getByRole('navigation', { name: 'Setup administration', exact: true }).boundingBox();
    const workspace = await page.getByRole('region', { name: 'Setup profiles', exact: true }).boundingBox();
    const header = await page.locator('.sso-header').boundingBox();
    const brand = await page.locator('.sso-brand').boundingBox();
    const context = await page.locator('.sso-header-context').boundingBox();
    const gutter = width > 760 ? 24 : 16;
    expect(navigation.x - panel.x).toBeGreaterThanOrEqual(gutter);
    expect(navigation.y - panel.y).toBeGreaterThanOrEqual(gutter);
    expect(workspace.x - panel.x).toBeGreaterThanOrEqual(gutter);
    expect(panel.x + panel.width - workspace.x - workspace.width).toBeGreaterThanOrEqual(gutter);
    expect(brand.x - header.x).toBeGreaterThanOrEqual(width > 760 ? 28 : 20);
    expect(brand.y - header.y).toBeGreaterThanOrEqual(width > 760 ? 24 : 16);
    expect(header.x + header.width - context.x - context.width).toBeGreaterThanOrEqual(width > 760 ? 28 : 20);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  }
  await page.getByRole('button', { name: 'New profile', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'New profile', exact: true });
  for (const width of [1440, 1920, 2560, 390]) {
    await page.setViewportSize({ width, height: 1000 });
    await expect(dialog.getByRole('textbox', { name: 'Profile name', exact: true })).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Save profile', exact: true })).toBeVisible();
    const bounds = await dialog.boundingBox();
    expect(bounds.x).toBeGreaterThanOrEqual(0);
    expect(bounds.x + bounds.width).toBeLessThanOrEqual(width);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  }
});

test('recipient identity help explains configuration without advancing the wizard', async ({ page, f }) => {
  await openLink(page, await f.issue('saml'));
  await page.getByTestId('next').click();
  await page.getByTestId('next').click();
  await page.getByTestId('metadata-mode-manual').click();
  await expect(page.getByTestId('entity-id')).toBeVisible();
  await usableHelp(page, 'About identity provider metadata');
  await expect(page.getByTestId('entity-id')).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  await expect(page.getByTestId('next')).toBeVisible();
});

test('long customer branding stays inside the header and mobile viewport', async ({ page, f }) => {
  const original = await f.mappingProfile();
  const profile = await f.call(`${f.links}/profiles/${original.id}`, { method: 'PUT', status: 200,
    data: { name: original.name, enabled: true, expectedVersion: original.version,
      policy: { ...original.policy, branding: { ...original.policy.branding, name: 'Department'.repeat(8) } } } });
  await openLink(page, await f.issue('oidc', { profileId: profile.id, profileRevision: profile.revision }));
  for (const width of [1440, 1920, 2560, 390]) {
    await page.setViewportSize({ width, height: 1000 });
    const header = await page.locator('.sso-header').boundingBox();
    const brand = await page.locator('.sso-brand').boundingBox();
    const context = await page.locator('.sso-header-context').boundingBox();
    expect(brand.x + brand.width).toBeLessThanOrEqual(context.x - 8);
    expect(context.x + context.width).toBeLessThanOrEqual(header.x + header.width - 16);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  }
});

test('owner errors preserve values and expose invalid sources after a protocol is disabled', async ({ page, f }) => {
  await issuerPanel(page, f, true);
  await page.getByRole('button', { name: 'Profiles', exact: true }).click();
  await page.getByRole('button', { name: 'New profile', exact: true }).click();
  const mutations = [];
  page.on('request', request => {
    if (request.method() === 'POST' && request.url().endsWith('/profiles')) mutations.push(request.url());
  });
  await page.getByRole('button', { name: 'Save profile', exact: true }).click();
  const name = page.getByRole('textbox', { name: 'Profile name', exact: true });
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#profile-name-error')).toHaveCSS('color', 'rgb(156, 55, 55)');
  await page.locator('.sso-error-summary a[href="#profile-name"]').click();
  await expect(name).toBeFocused();
  await name.fill('Browser validation profile');
  await page.locator('#mapping-0-saml').fill('<invalid>');
  await page.getByRole('checkbox', { name: 'SAML', exact: true }).uncheck();
  await page.getByRole('button', { name: 'Save profile', exact: true }).click();
  expect(mutations).toHaveLength(0);
  await page.locator('.sso-error-summary a[href="#mapping-0-saml"]').click();
  await expect(page.locator('#mapping-0-saml')).toBeVisible();
  await expect(page.locator('#mapping-0-saml')).toBeFocused();
  await expect(name).toHaveValue('Browser validation profile');
  await page.locator('#mapping-0-saml').fill('email');
  const published = page.waitForResponse(response => response.request().method() === 'POST' && response.url().endsWith('/profiles'));
  await page.getByRole('button', { name: 'Save profile', exact: true }).click();
  expect((await published).status()).toBe(201);
  await expect(page.getByRole('dialog', { name: 'New profile', exact: true })).toHaveCount(0);
  await expect(page.getByRole('table', { name: 'Saved setup profiles' })
    .getByRole('row').filter({ hasText: 'Browser validation profile' })).toBeVisible();
});

test('recipient malformed input is explained before any draft mutation and corrects in place', async ({ page, f }) => {
  await openLink(page, await f.issue('oidc'));
  await page.getByTestId('next').press('Enter');
  await expect(page.getByRole('heading', { name: 'Create application', exact: true })).toBeFocused();
  await expect(page.getByTestId('next')).toBeEnabled();
  await page.getByTestId('next').press('Enter');
  await expect(page.getByRole('heading', { name: 'Configure connection', exact: true })).toBeFocused();
  const mutations = [];
  page.on('request', request => {
    if (request.method() === 'POST' && request.url().endsWith('/session/draft')) mutations.push(request.url());
  });
  await page.getByTestId('metadata-mode-manual').click();
  await page.getByTestId('authorization-url').fill('https:///idp.example/auth');
  await page.getByTestId('next').click();
  await expect(page.locator('.sso-error-summary')).toBeFocused();
  await expect(page.locator('.sso-error-summary')).not.toContainText('discovery document');
  await expect(page.getByText(/switch to Automatic/)).toBeVisible();
  await expect(page.getByTestId('authorization-url')).toHaveAttribute('aria-invalid', 'true');
  await page.locator('.sso-error-summary a[href="#authorization-url"]').click();
  await expect(page.getByTestId('authorization-url')).toBeFocused();
  await page.getByTestId('authorization-url').fill(f.oidc.authorizationUrl);
  await expect(page.getByTestId('authorization-url')).toHaveAttribute('aria-invalid', 'false');
  await expect(page.getByTestId('authorization-url')).toBeFocused();
  await expect(page.getByTestId('client-id')).toHaveAttribute('aria-invalid', 'true');
  expect(mutations).toHaveLength(0);
});
