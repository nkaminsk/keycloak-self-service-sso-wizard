import { test, expect } from '../support/fixtures.js';
import { adminPassword } from '../support/stack.js';
import { login, openLink, wizardDraft, probe, activate } from '../support/ui.js';

const instance = '/admin/realms/master/idp-setup-links/workspace/profiles';
const writable = value => ({ completionOrigins: value.completionOrigins,
  defaultProfileId: value.defaultProfileId, defaultProfileRevision: value.defaultProfileRevision,
  supportUrl: value.supportUrl ?? null, returnUrl: value.returnUrl ?? null });
const save = (f, path, current, changes = {}, status = 204) => f.call(`${path}/settings`, {
  method: 'PUT', status, data: { ...writable(current), ...changes },
});
const preview = (f, path, id) => f.call(`${path}/${id ? `${id}/` : ''}preview`, {
  method: 'POST', data: { organizationId: f.org.id, protocols: ['oidc'], requireTwoSuccessfulTests: true },
});

test('instance completion URLs save once, inherit per realm, and remain frozen on a completed no-profile invitation', async ({ page, browser, f }) => {
  const original = await f.call(`${instance}/settings`);
  const realmPath = `${f.links}/profiles`;
  const realmOriginal = await f.call(`${realmPath}/settings`);
  const supportUrl = 'https://customer.example/help/sso';
  const returnUrl = 'https://customer.example/settings/sso';
  const context = await browser.newContext();
  try {
    await save(f, instance, original, { defaultProfileId: null, defaultProfileRevision: null });
    await save(f, realmPath, realmOriginal, { defaultProfileId: null, defaultProfileRevision: null, supportUrl: null, returnUrl: null });
    await page.goto(`${f.base}/realms/master/idp-setup/admin`);
    await login(page, 'admin', adminPassword);
    await page.getByRole('button', { name: 'Settings', exact: true }).click();
    await expect(page.getByRole('radio', { name: 'Instance settings', exact: true })).toBeChecked();
    await page.getByText('After-setup links', { exact: true }).click();
    await page.getByRole('textbox', { name: 'Support URL', exact: true }).fill(supportUrl);
    await page.getByRole('textbox', { name: 'Return URL', exact: true }).fill(returnUrl);
    const saving = page.waitForResponse(response => response.url().endsWith(`${instance}/settings`)
      && response.request().method() === 'PUT');
    await page.getByRole('button', { name: 'Save instance settings', exact: true }).click();
    const saved = await saving;
    expect(saved.status()).toBe(204);
    expect(saved.request().postDataJSON()).toMatchObject({ supportUrl, returnUrl });
    expect(Object.keys(saved.request().postDataJSON()).sort()).toEqual([
      'completionOrigins', 'defaultProfileId', 'defaultProfileRevision', 'returnUrl', 'supportUrl',
    ]);
    const settings = await f.call(`${realmPath}/settings`);
    expect(settings).toMatchObject({ supportUrl: null, returnUrl: null, inheritedSupportUrl: supportUrl, inheritedReturnUrl: returnUrl });
    expect(settings.completionOrigins).toEqual([]);
    expect((await preview(f, realmPath)).policy.completion).toEqual({ supportUrl, returnUrl });
    expect(await f.call(`/admin/realms/${f.idpRealm}/idp-setup-links/profiles/settings`))
      .toMatchObject({ inheritedSupportUrl: supportUrl, inheritedReturnUrl: returnUrl });

    const link = await f.issue('oidc');
    expect(link.profileId ?? null).toBeNull();
    const recipient = await context.newPage();
    await openLink(recipient, link);
    const nextReturn = 'https://customer.example/new-home';
    const realmSupport = 'https://realm-support.example/sso';
    await save(f, instance, await f.call(`${instance}/settings`), { returnUrl: nextReturn });
    await save(f, realmPath, settings, { supportUrl: realmSupport });
    expect((await preview(f, realmPath)).policy.completion).toEqual({ supportUrl: realmSupport, returnUrl: nextReturn });
    await wizardDraft(recipient, f);
    await (await probe(recipient, 1)).close();
    await (await probe(recipient, 2)).close();
    await activate(recipient);
    const completed = recipient.getByRole('navigation', { name: 'After-setup links', exact: true });
    await expect(completed.getByRole('link', { name: 'Get support', exact: true })).toHaveAttribute('href', supportUrl);
    await expect(completed.getByRole('link', { name: 'Return to your application', exact: true })).toHaveAttribute('href', returnUrl);
  } finally {
    await context.close();
    await save(f, realmPath, realmOriginal);
    await save(f, instance, original);
  }
});

test('URL defaults preserve legacy writes, clear to inheritance, validate atomically, and permit profile overrides', { tag: '@server' }, async ({ f }) => {
  const original = await f.call(`${instance}/settings`);
  const path = `${f.links}/profiles`;
  const realmOriginal = await f.call(`${path}/settings`);
  try {
    const defaults = { supportUrl: 'https://instance.example/help', returnUrl: 'https://instance.example/app' };
    await save(f, instance, original, { ...defaults, defaultProfileId: null, defaultProfileRevision: null });
    await f.call(`${instance}/settings`, { method: 'PUT', status: 204, data: {
      completionOrigins: original.completionOrigins, defaultProfileId: null, defaultProfileRevision: null,
    } });
    expect(await f.call(`${instance}/settings`)).toMatchObject(defaults);
    await save(f, path, realmOriginal, { supportUrl: 'https://realm.example/help', returnUrl: null });
    expect((await preview(f, path)).policy.completion).toEqual({ ...defaults, supportUrl: 'https://realm.example/help' });
    const { policy } = await f.mappingProfile();
    policy.completion = { supportUrl: null, returnUrl: 'https://instance.example/profile-home' };
    const profile = await f.call(path, { method: 'POST', status: 201, data: { name: 'Completion overrides', policy } });
    expect((await preview(f, path, profile.id)).policy.completion)
      .toEqual({ supportUrl: 'https://realm.example/help', returnUrl: policy.completion.returnUrl });
    const before = await f.call(`${path}/settings`);
    await save(f, path, before, { supportUrl: 'https://other.example/help', returnUrl: 'http://unsafe.example/home' }, 400);
    expect(await f.call(`${path}/settings`)).toEqual(before);
    await save(f, path, before, { supportUrl: null });
    expect((await preview(f, path)).policy.completion).toEqual(defaults);
  } finally {
    await save(f, path, realmOriginal);
    await save(f, instance, original);
  }
});
