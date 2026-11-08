// Fixed, container-local endpoint; never interpolate message content into a command.
export async function readMailbox(compose) {
  const { stdout } = await compose('exec', '-T', 'mail', 'node', '-e',
    "fetch('http://127.0.0.1:8098/messages',{signal:AbortSignal.timeout(3000)})"
    + ".then(r=>{if(!r.ok)throw Error('Mailbox unavailable');return r.text()})"
    + ".then(s=>process.stdout.write(s)).catch(()=>{process.stderr.write('Mailbox unavailable');process.exitCode=1})");
  return JSON.parse(stdout);
}

function mimeBodies(raw, depth = 0) {
  if (depth > 4) throw new Error('Native verification email MIME nesting limit');
  const separator = raw.search(/\r?\n\r?\n/);
  if (separator < 0) return [];
  const headers = raw.slice(0, separator).replace(/\r?\n[ \t]+/g, ' ');
  const body = raw.slice(separator).replace(/^\r?\n\r?\n/, '');
  const boundary = headers.match(/boundary\s*=\s*(?:"([^"\r\n]+)"|([^;\s]+))/i);
  if (boundary) {
    const parts = body.split(`--${boundary[1] || boundary[2]}`).slice(1, 17);
    return parts.filter(part => !part.startsWith('--')).flatMap(part => mimeBodies(part.replace(/^\r?\n/, ''), depth + 1));
  }
  if (/content-transfer-encoding:\s*base64/i.test(headers)) return [Buffer.from(body, 'base64').toString('utf8')];
  if (/content-transfer-encoding:\s*quoted-printable/i.test(headers)) {
    return [body.replace(/=\r?\n/g, '').replace(/=([a-f\d]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))];
  }
  return [body];
}

export function actionTokenUrl(raw, f) {
  const links = new Set(mimeBodies(raw).flatMap(body => body.replaceAll('&amp;', '&')
    .match(/https?:\/\/[^\s<>"']+/g) || []).filter(link => link.includes('/login-actions/action-token')));
  if (links.size !== 1) throw new Error('Native verification email must contain one native action');
  let action;
  try { action = new URL([...links][0]); } catch { throw new Error('Invalid native verification action'); }
  const base = new URL(f.base);
  const expected = `${base.pathname.replace(/\/$/, '')}/realms/${encodeURIComponent(f.realm)}/login-actions/action-token`;
  if (action.origin !== base.origin || action.pathname !== expected || action.username || action.password
    || action.hash || !action.searchParams.get('key')) throw new Error('Unexpected native verification action origin, realm or token');
  return action.href;
}

export async function waitForApplicationCallback(page, f, { cursor, email, timeout = 30_000 }) {
  const callback = new URL(`${f.base}/app-callback`);
  const nativeActions = `${new URL(f.base).pathname.replace(/\/$/, '')}/realms/${encodeURIComponent(f.realm)}/login-actions/`;
  const atCallback = url => url.origin === callback.origin && url.pathname === callback.pathname;
  const deadline = Date.now() + timeout;
  let followed = false, navigationFailed = false;
  do {
    const current = new URL(page.url());
    if (atCallback(current)) return;
    if (!followed) {
      const { messages } = await f.stack.mailbox();
      const message = messages.find(item => item.id > cursor && item.to.includes(email.toLowerCase()));
      if (message) {
        const action = actionTokenUrl(message.raw, f);
        // SMTP can deliver before the native broker redirect commits its verification document.
        try {
          await page.waitForURL(url => atCallback(url) ||
            (url.origin === callback.origin && url.pathname.startsWith(nativeActions)),
          { waitUntil: 'domcontentloaded', timeout: Math.max(1, deadline - Date.now()) });
          if (atCallback(new URL(page.url()))) return;
          await page.getByRole('heading', { name: 'Email verification', exact: true })
            .waitFor({ state: 'visible', timeout: Math.max(1, deadline - Date.now()) });
        } catch { break; }
        if (Date.now() >= deadline) break;
        followed = true; // Never replay a consumed token, even if native sign-in fails.
        // Preserve the original browser authentication session so Keycloak resumes its broker flow.
        try { await page.goto(action, { waitUntil: 'commit', timeout: Math.max(1, deadline - Date.now()) }); }
        // Native verification can interrupt this navigation while resuming the broker flow.
        catch { navigationFailed = true; }
        continue;
      }
    }
    await new Promise(resolve => setTimeout(resolve, 250));
  } while (Date.now() < deadline);
  throw new Error(navigationFailed ? 'Native email verification navigation failed before application callback'
    : 'Application sign-in did not reach its callback after native email verification');
}
