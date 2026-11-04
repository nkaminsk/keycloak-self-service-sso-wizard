import { test, expect } from '../support/fixtures.js';
import { openLink, wizardDraft, probe, activate, sessionRequest } from '../support/ui.js';

test('distinct same-realm links keep independent cookies, recovery and activation', async ({ browser, f }) => {
  const context = await browser.newContext();
  try {
    const a = await context.newPage(), b = await context.newPage();
    await openLink(a, await f.issue('oidc'));
    const aUrl = a.url();
    expect(new URL(aUrl).searchParams.get('setup')).toBeTruthy();
    const draftA = await wizardDraft(a, f, 'oidc');
    const before = await f.federation();
    await openLink(b, await f.issue('saml'));
    const bUrl = b.url();
    expect(new URL(bUrl).searchParams.get('setup')).not.toBe(new URL(aUrl).searchParams.get('setup'));
    const draftB = await wizardDraft(b, f, 'saml');
    const cookies = (await context.cookies()).filter(c => c.name.startsWith('kc_idp_setup_session_'));
    expect(cookies).toHaveLength(2);
    expect(cookies.every(c => c.httpOnly && c.sameSite === 'Lax')).toBe(true);
    const stateA = await sessionRequest(a, f, '');
    const stateB = await sessionRequest(b, f, '');
    expect(stateA.body.redirectUri).toBe(draftA.redirectUri);
    expect(stateB.body.redirectUri).toBe(draftB.redirectUri);
    expect((await sessionRequest(b, f, '/test', {}, { csrf: stateA.session.csrfToken })).status).toBe(404);
    for (const [page, url, draft] of [[a, aUrl, draftA], [b, bUrl, draftB]]) {
      await page.goto(url);
      await expect(page.getByTestId('run-probe-1')).toBeVisible();
      expect((await sessionRequest(page, f, '')).body.redirectUri).toBe(draft.redirectUri);
      const first = await probe(page, 1); await first.close();
      const second = await probe(page, 2); await second.close();
    }
    expect(await f.federation()).toEqual(before);
    const ambiguous = await context.newPage();
    await ambiguous.goto(f.wizard);
    await expect(ambiguous.getByText('More than one setup is open.', { exact: false })).toBeVisible();
    await ambiguous.close();
    await activate(a);
    expect((await sessionRequest(b, f, '')).body.status).not.toBe('ACTIVATED');
    await b.reload();
    await expect(b.getByTestId('probe-2-result')).toBeVisible();
    await activate(b);
    expect((await f.providers()).filter(p => !p.config['kc.setup.link.id'])).toHaveLength(2);
  } finally { await context.close(); }
});
