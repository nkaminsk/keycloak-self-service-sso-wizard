// Disposable, unpublished OTLP/HTTP collector. Bounded memory; no payload logging or disk writes.
const http = require('node:http');
const bodies = [];
const paths = new Set();
http.createServer((request, response) => {
  if (request.url === '/stats' && request.method === 'GET') {
    response.setHeader('Content-Type', 'application/json');
    return response.end(JSON.stringify({ batches: bodies.length, bytes: bodies.reduce((n, b) => n + b.length, 0), paths: [...paths] }));
  }
  if (paths.size < 8) paths.add(request.url.slice(0, 128));
  if (request.method === 'GET' && /^\/observed\/[a-f0-9]{32}$/.test(request.url)) {
    const id = Buffer.from(request.url.split('/').at(-1), 'hex');
    response.setHeader('Content-Type', 'application/json');
    return response.end(JSON.stringify({ observed: bodies.some(body => body.includes(id)) }));
  }
  if (request.method !== 'POST' || request.url !== '/v1/traces') {
    response.writeHead(404); return response.end();
  }
  let length = 0;
  const chunks = [];
  request.on('data', chunk => {
    length += chunk.length;
    if (length > 1024 * 1024) request.destroy(); else chunks.push(chunk);
  });
  request.on('end', () => {
    if (bodies.length >= 64) bodies.shift();
    bodies.push(Buffer.concat(chunks));
    response.setHeader('Content-Type', 'application/x-protobuf'); response.end();
  });
}).listen(4318, '0.0.0.0');
