import net from 'node:net';
import http from 'node:http';
import { pathToFileURL } from 'node:url';

// Disposable SMTP sink: no delivery, credentials, filesystem writes or published HTTP port.
export async function startMailbox({ smtpPort = 2525, httpPort = 8098, host = '0.0.0.0',
  maxMessages = 16, maxMessageBytes = 32 * 1024, maxConnections = 8, idleTimeout = 10_000 } = {}) {
  const messages = [], sockets = new Set();
  let cursor = 0;
  const track = socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => sockets.delete(socket));
    socket.setTimeout(idleTimeout, () => socket.destroy());
  };
  const smtp = net.createServer(socket => {
    track(socket);
    const lifetime = setTimeout(() => socket.destroy(), 30_000);
    socket.once('close', () => clearTimeout(lifetime));
    let pending = '', from, to = [], data, bytes = 0, commands = 0, received = 0;
    const reset = () => { from = undefined; to = []; data = undefined; bytes = 0; };
    const fail = reply => { socket.end(`${reply}\r\n`); };
    socket.write('220 disposable-fixture ESMTP\r\n');
    socket.on('data', chunk => {
      received += chunk.length;
      if (received > maxMessageBytes * 4) return fail('552 Session size limit');
      pending += chunk.toString('utf8');
      while (!socket.writableEnded) {
        const end = pending.indexOf('\r\n');
        if (end < 0) {
          if (Buffer.byteLength(pending) > 8192) fail('552 Line too long');
          break;
        }
        const line = pending.slice(0, end); pending = pending.slice(end + 2);
        if (Buffer.byteLength(line) > 8192) return fail('552 Line too long');
        if (data) {
          if (line === '.') {
            messages.push({ id: ++cursor, to: [...to], raw: data.join('\r\n') + '\r\n' });
            if (messages.length > maxMessages) messages.shift();
            reset(); socket.write('250 Message accepted\r\n');
          } else {
            const unstuffed = line.startsWith('..') ? line.slice(1) : line;
            bytes += Buffer.byteLength(unstuffed) + 2;
            if (bytes > maxMessageBytes) return fail('552 Message too large');
            data.push(unstuffed);
          }
          continue;
        }
        if (++commands > 128) return fail('421 Command limit');
        const sender = line.match(/^MAIL FROM:<([^<>\s]{1,254})>(?: SIZE=\d+)?$/i);
        const recipient = line.match(/^RCPT TO:<([^<>\s]{1,254})>$/i);
        if (/^(?:EHLO|HELO) .+$/i.test(line)) {
          reset(); socket.write(`250-disposable-fixture\r\n250 SIZE ${maxMessageBytes}\r\n`);
        } else if (sender) {
          reset(); from = sender[1]; socket.write('250 Sender accepted\r\n');
        } else if (recipient) {
          if (!from) socket.write('503 MAIL required\r\n');
          else if (to.length >= 8) socket.write('452 Recipient limit\r\n');
          else { to.push(recipient[1].toLowerCase()); socket.write('250 Recipient accepted\r\n'); }
        } else if (/^DATA$/i.test(line)) {
          if (!from || !to.length) socket.write('503 Envelope required\r\n');
          else { data = []; socket.write('354 End with CRLF.CRLF\r\n'); }
        } else if (/^RSET$/i.test(line)) { reset(); socket.write('250 Reset\r\n'); }
        else if (/^NOOP$/i.test(line)) socket.write('250 OK\r\n');
        else if (/^QUIT$/i.test(line)) fail('221 Bye');
        else socket.write('502 Unsupported command\r\n');
      }
    });
  });
  smtp.maxConnections = maxConnections;
  const api = http.createServer({ maxHeaderSize: 4096 }, (request, response) => {
    if (request.method !== 'GET') response.writeHead(405).end();
    else if (request.url !== '/messages') response.writeHead(404).end();
    else response.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
      .end(JSON.stringify({ cursor, messages }));
  });
  api.on('connection', track);
  api.maxConnections = 4;
  api.requestTimeout = api.headersTimeout = 5000;
  api.keepAliveTimeout = 1000;
  api.maxRequestsPerSocket = 4;
  const listen = (server, port, address) => new Promise((resolve, reject) => {
    server.once('error', reject); server.listen(port, address, resolve);
  });
  const close = async () => {
    for (const socket of sockets) socket.destroy();
    await Promise.all([smtp, api].map(server => new Promise(resolve => server.close(resolve))));
  };
  try {
    await listen(smtp, smtpPort, host);
    // Only docker compose exec in this container reads the mailbox.
    await listen(api, httpPort, '127.0.0.1');
    return { smtpPort: smtp.address().port, httpPort: api.address().port, close };
  } catch (error) { await close(); throw error; }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await startMailbox();
