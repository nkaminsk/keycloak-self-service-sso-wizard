// Disposable local fixture only. No network port is published outside its node.
const http = require('node:http');
const events = [];
let inFlight = 0, maxInFlight = 0;
http.createServer((request, response) => {
  if (request.method === 'GET' && request.url === '/stats') {
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ events, inFlight, maxInFlight })); return;
  }
  if (request.method !== 'POST' || !['/fast', '/slow', '/failure'].includes(request.url)) {
    response.writeHead(404); response.end(); return;
  }
  let body = '';
  request.on('data', chunk => {
    body += chunk;
    if (body.length > 16_384) request.destroy();
  });
  request.on('end', () => {
    inFlight++; maxInFlight = Math.max(maxInFlight, inFlight);
    events.push({ id: request.headers['x-idp-setup-event-id'], signature: request.headers['x-idp-setup-signature'],
      body, path: request.url, receivedAt: Date.now() });
    if (events.length > 5000) events.shift();
    const finish = () => { inFlight--; response.writeHead(request.url === '/failure' ? 503 : 204); response.end(); };
    if (request.url === '/slow') setTimeout(finish, 1500); else finish();
  });
}).listen(8099, '127.0.0.1');
