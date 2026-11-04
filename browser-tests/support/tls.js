import https from 'node:https';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, unlink, rmdir, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Agent, getGlobalDispatcher, setGlobalDispatcher } from 'undici';

/** Test-only loopback TLS terminator; generated CA/key never leave this disposable worker. */
export async function tlsProxy(backend) {
  const directory = await mkdtemp(join(tmpdir(), 'idp-browser-tls-'));
  const keyPath = join(directory, 'key.pem'), certPath = join(directory, 'cert.pem');
  let openssl = process.env.OPENSSL || 'openssl';
  if (process.platform === 'win32' && !process.env.OPENSSL) {
    const bundled = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
    try { await access(bundled); openssl = bundled; } catch { /* PATH fallback */ }
  }
  const cleanup = async () => {
    await Promise.all([unlink(keyPath).catch(() => {}), unlink(certPath).catch(() => {})]);
    await rmdir(directory);
  };
  try {
    await promisify(execFile)(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', keyPath, '-out', certPath],
    { timeout: 30_000 });
    const cert = await readFile(certPath), key = await readFile(keyPath);
    const server = https.createServer({ cert, key }, (request, response) => {
      const upstream = http.request(new URL(request.url, backend), { method: request.method, headers: {
        ...request.headers, host: request.headers.host, 'x-forwarded-proto': 'https',
        'x-forwarded-host': request.headers.host, 'x-forwarded-port': String(server.address().port),
        'x-forwarded-for': '127.0.0.1',
      } }, incoming => {
        response.writeHead(incoming.statusCode, incoming.headers);
        incoming.pipe(response);
      });
      upstream.on('error', () => { response.writeHead(502); response.end('Fixture backend unavailable'); });
      request.pipe(upstream);
    });
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const previous = getGlobalDispatcher();
    const dispatcher = new Agent({ connect: { ca: cert } });
    setGlobalDispatcher(dispatcher); // Node requests trust precisely this generated local certificate.
    return { origin: `https://localhost:${server.address().port}`, close: async () => {
      setGlobalDispatcher(previous);
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
      await dispatcher.close();
      await cleanup();
    } };
  } catch (error) { await cleanup(); throw error; }
}
