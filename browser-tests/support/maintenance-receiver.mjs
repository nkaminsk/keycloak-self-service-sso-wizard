import http from 'node:http';

// This receiver shares only the disposable Keycloak container's network namespace.
// Keep credential/token material out of logs and retained fixture state.
const empty = () => ({ requests: 0, proxyTokenRequests: 0, proxyUserInfoRequests: 0 });
let state = empty();
let upstream;
http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, 'http://127.0.0.1:8097');
    if (url.pathname === '/stats') {
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(state));
      return;
    }
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    if (url.pathname === '/reset') {
      state = empty();
      response.writeHead(204).end();
      return;
    }
    if (url.pathname === '/configure') {
      const next = new URL(JSON.parse(body.toString()).upstream);
      if (next.origin !== 'http://127.0.0.1:8080' || !next.pathname.endsWith('/protocol/openid-connect'))
        throw new Error('Invalid disposable upstream');
      upstream = next;
      response.writeHead(204).end();
      return;
    }
    const proxy = url.pathname.match(/^\/proxy\/(?:current|next)\/(token|userinfo)$/);
    if (proxy && upstream) {
      state[proxy[1] === 'token' ? 'proxyTokenRequests' : 'proxyUserInfoRequests']++;
      const result = await fetch(`${upstream.href}/${proxy[1]}${url.search}`, {
        method: request.method, redirect: 'manual', headers: {
          ...(request.headers['content-type'] ? { 'Content-Type': request.headers['content-type'] } : {}),
          ...(request.headers.authorization ? { Authorization: request.headers.authorization } : {}),
        }, ...(request.method === 'GET' ? {} : { body }),
      });
      response.writeHead(result.status, { 'Content-Type': result.headers.get('content-type') || 'application/json' });
      response.end(Buffer.from(await result.arrayBuffer()));
      return;
    }
    state.requests++;
    response.writeHead(400, { 'Content-Type': 'application/json' });
    response.end('{"error":"invalid_grant"}');
  } catch {
    response.writeHead(500).end();
  }
}).listen(8097, '127.0.0.1');
