import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { once } from 'node:events';
import { startMailbox } from '../browser-tests/support/mailbox.mjs';
import { actionTokenUrl, waitForApplicationCallback } from '../browser-tests/support/native-email.js';

const fixture = { base: 'http://localhost:12345/auth', realm: 'browser-example' };
const action = 'http://localhost:12345/auth/realms/browser-example/login-actions/action-token?key=synthetic-token&client_id=fixture-app';
const plain = link => `Content-Type: text/plain; charset=UTF-8\r\n\r\nVerify your email:\r\n${link}\r\n`;

async function client(port) {
  const socket = net.createConnection({ host: '127.0.0.1', port });
  socket.setTimeout(2000, () => socket.destroy(new Error('Test SMTP timeout')));
  let pending = '', replies = [], waiter;
  socket.on('data', chunk => {
    pending += chunk.toString();
    while (/^\d{3} .*\r\n|\r\n\d{3} .*\r\n/.test(pending)) {
      const match = pending.match(/(?:^|\r\n)\d{3} [^\r\n]*\r\n/);
      const end = match.index + match[0].length;
      replies.push(pending.slice(0, end)); pending = pending.slice(end);
      if (waiter) { const next = waiter; waiter = undefined; next.resolve(replies.shift()); }
    }
  });
  socket.on('error', error => { if (waiter) waiter.reject(error); });
  const reply = () => replies.length ? Promise.resolve(replies.shift())
    : new Promise((resolve, reject) => { waiter = { resolve, reject }; });
  assert.match(await reply(), /^220 /);
  return { socket, command: async (command, status) => {
    socket.write(`${command}\r\n`);
    assert.match(await reply(), new RegExp(`(?:^|\\r\\n)${status} `));
  } };
}

async function deliver(mailbox, raw, recipient = 'person@acme.example') {
  const smtp = await client(mailbox.smtpPort);
  try {
    await smtp.command('EHLO synthetic.example', 250);
    await smtp.command('MAIL FROM:<fixture@example.test>', 250);
    await smtp.command(`RCPT TO:<${recipient}>`, 250);
    await smtp.command('DATA', 354);
    await smtp.command(`${raw.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..')}\r\n.`, 250);
    await smtp.command('QUIT', 221);
  } finally { smtp.socket.destroy(); }
}

async function mailboxFor(t, options = {}) {
  const mailbox = await startMailbox({ smtpPort: 0, httpPort: 0, host: '127.0.0.1', ...options });
  t.after(() => mailbox.close());
  return mailbox;
}

const snapshot = async mailbox => (await fetch(`http://127.0.0.1:${mailbox.httpPort}/messages`)).json();

test('SMTP stores envelope recipients and unstuffed MIME data for native email actions', async t => {
  const mailbox = await mailboxFor(t);
  await deliver(mailbox, plain(action) + '.dot-stuffed\r\n');
  const state = await snapshot(mailbox);
  assert.equal(state.cursor, 1);
  assert.deepEqual(state.messages[0].to, ['person@acme.example']);
  assert.match(state.messages[0].raw, /\r\n\.dot-stuffed\r\n/);
  assert.equal(actionTokenUrl(state.messages[0].raw, fixture), action);
  assert.equal((await fetch(`http://127.0.0.1:${mailbox.httpPort}/unknown`)).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${mailbox.httpPort}/messages`, { method: 'POST' })).status, 405);
});

test('mailbox evicts old messages while its cursor stays monotonic', async t => {
  const mailbox = await mailboxFor(t, { maxMessages: 2 });
  for (let index = 0; index < 3; index++) await deliver(mailbox, plain(action));
  const state = await snapshot(mailbox);
  assert.equal(state.cursor, 3);
  assert.deepEqual(state.messages.map(message => message.id), [2, 3]);
});

test('SMTP rejects out-of-order envelopes and oversized data without retaining it', async t => {
  const mailbox = await mailboxFor(t, { maxMessageBytes: 256 });
  const smtp = await client(mailbox.smtpPort);
  t.after(() => smtp.socket.destroy());
  await smtp.command('RCPT TO:<person@acme.example>', 503);
  await smtp.command('MAIL FROM:<fixture@example.test>', 250);
  await smtp.command('RCPT TO:<person@acme.example>', 250);
  await smtp.command('DATA', 354);
  await smtp.command('x'.repeat(257), 552);
  assert.deepEqual(await snapshot(mailbox), { cursor: 0, messages: [] });
});

test('SMTP bounds concurrent sockets and expires idle sessions', async t => {
  const mailbox = await mailboxFor(t, { maxConnections: 1, idleTimeout: 300 });
  const smtp = await client(mailbox.smtpPort);
  const idleClosed = once(smtp.socket, 'close');
  t.after(() => smtp.socket.destroy());
  const extra = net.createConnection({ host: '127.0.0.1', port: mailbox.smtpPort });
  t.after(() => extra.destroy());
  await once(extra, 'close');
  await idleClosed;
  assert.deepEqual(await snapshot(mailbox), { cursor: 0, messages: [] });
});

for (const [encoding, body] of [
  ['quoted-printable', 'http://localhost:12345/auth/realms/browser-example/login-actions/action-=\r\ntoken?key=3Dsynthetic-token&client_id=3Dfixture-app'],
  ['base64', Buffer.from(`<a href="${action.replaceAll('&', '&amp;')}">Verify email</a>`).toString('base64')],
]) {
  test(`native action parser decodes multipart ${encoding} with the /auth prefix`, () => {
    const mime = `Content-Type: multipart/alternative; boundary="fixture-boundary"\r\n\r\n`
      + `--fixture-boundary\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: ${encoding}\r\n\r\n${body}\r\n`
      + '--fixture-boundary--\r\n';
    assert.equal(actionTokenUrl(mime, fixture), action);
  });
}

test('native action parser rejects foreign origins, realms, paths and absent tokens without leaking links', () => {
  for (const bad of [action.replace('localhost:12345', 'attacker.example'),
    action.replace('browser-example', 'another-realm'), action.replace('/auth/realms/', '/realms/'),
    action.replace('action-token', 'authenticate'), action.replace('key=synthetic-token', 'key=')]) {
    assert.throws(() => actionTokenUrl(plain(bad), fixture), error =>
      /native.*action|verification.*action/i.test(error.message) && !error.message.includes('synthetic-token'));
  }
});

test('application completion ignores stale and other-recipient mail before following one fresh native action', async () => {
  const callback = `${fixture.base}/app-callback?code=real-code&state=original-state`;
  const visited = [];
  let location = `${fixture.base}/realms/${fixture.realm}/login-actions/required-action`;
  const page = { url: () => location, goto: async url => { visited.push(url); location = callback; } };
  const f = { ...fixture, stack: { mailbox: async () => ({ cursor: 3, messages: [
    { id: 1, to: ['person@acme.example'], raw: plain(action.replace('localhost:12345', 'stale.example')) },
    { id: 2, to: ['other@acme.example'], raw: plain(action.replace('localhost:12345', 'unrelated.example')) },
    { id: 3, to: ['person@acme.example'], raw: plain(action) },
  ] }) } };
  await waitForApplicationCallback(page, f, { cursor: 1, email: 'person@acme.example' });
  assert.deepEqual(visited, [action]);
  assert.equal(location, callback);
});

test('application completion never replays a native action when it did not finish sign-in', async () => {
  let navigations = 0;
  const page = { url: () => `${fixture.base}/verify-email`, goto: async () => { navigations++; } };
  const f = { ...fixture, stack: { mailbox: async () => ({ cursor: 1,
    messages: [{ id: 1, to: ['person@acme.example'], raw: plain(action) }] }) } };
  await assert.rejects(waitForApplicationCallback(page, f, {
    cursor: 0, email: 'person@acme.example', timeout: 25,
  }), /Application sign-in did not reach its callback/);
  assert.equal(navigations, 1);
});

test('application completion rejects a fresh foreign action before browser navigation', async () => {
  let navigations = 0;
  const page = { url: () => `${fixture.base}/verify-email`, goto: async () => { navigations++; } };
  const f = { ...fixture, stack: { mailbox: async () => ({ cursor: 1, messages: [
    { id: 1, to: ['person@acme.example'], raw: plain(action.replace('localhost:12345', 'attacker.example')) },
  ] }) } };
  await assert.rejects(waitForApplicationCallback(page, f, {
    cursor: 0, email: 'person@acme.example',
  }), /Unexpected native verification action/);
  assert.equal(navigations, 0);
});

test('application completion waits for the exact callback after interrupted native action navigation', async t => {
  const callback = `${fixture.base}/app-callback?code=real-code&state=original-state`;
  let location = `${fixture.base}/verify-email`, continuation;
  const visited = [];
  t.after(() => clearTimeout(continuation));
  const page = { url: () => location, goto: async (url, options) => {
    visited.push({ url, options });
    continuation = setTimeout(() => { location = callback; }, 25);
    throw new Error(`Navigation to ${action} interrupted by native first-broker-login`);
  } };
  const f = { ...fixture, stack: { mailbox: async () => ({ cursor: 1,
    messages: [{ id: 1, to: ['person@acme.example'], raw: plain(action) }] }) } };
  await waitForApplicationCallback(page, f, { cursor: 0, email: 'person@acme.example', timeout: 1000 });
  assert.deepEqual(visited, [{ url: action, options: { waitUntil: 'commit' } }]);
  assert.equal(location, callback);
});

for (const [outcome, destination] of [
  ['stays on verification', `${fixture.base}/verify-email`],
  ['reaches a foreign-origin callback', 'http://attacker.example/auth/app-callback?code=wrong-code'],
  ['reaches a wrong-path callback', `${fixture.base}/other-callback?code=wrong-code`],
]) {
  test(`application completion times out without replay when interrupted navigation ${outcome}`, async () => {
    let navigations = 0;
    let location = `${fixture.base}/verify-email`;
    const page = { url: () => location, goto: async () => {
      navigations++; location = destination;
      throw new Error(`Navigation to ${action} interrupted by native first-broker-login`);
    } };
    const f = { ...fixture, stack: { mailbox: async () => ({ cursor: 1,
      messages: [{ id: 1, to: ['person@acme.example'], raw: plain(action) }] }) } };
    const started = Date.now();
    await assert.rejects(waitForApplicationCallback(page, f, {
      cursor: 0, email: 'person@acme.example', timeout: 25,
    }), error => error.message === 'Native email verification navigation failed before application callback'
      && !error.message.includes('synthetic-token'));
    assert.ok(Date.now() - started >= 25, 'navigation errors must wait for the callback deadline');
    assert.equal(navigations, 1);
  });
}
