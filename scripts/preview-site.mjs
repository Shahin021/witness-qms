#!/usr/bin/env node
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
let siteDir = path.join(ROOT, 'site');
let noOpen = false;
let preferredPort = 0;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--dir' && args[i + 1]) siteDir = path.resolve(args[++i]);
  else if (args[i] === '--port' && args[i + 1]) preferredPort = Number(args[++i]);
  else if (args[i] === '--no-open') noOpen = true;
}

if (!Number.isInteger(preferredPort) || preferredPort < 0 || preferredPort > 65535) {
  console.error('Invalid port number');
  process.exit(2);
}

const realSite = fs.realpathSync(siteDir);
const MIME = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.webp', 'image/webp'],
  ['.ico', 'image/x-icon'],
  ['.txt', 'text/plain; charset=utf-8'],
]);

const server = http.createServer((req, res) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
    return;
  }
  let urlPath = '/';
  try {
    urlPath = decodeURIComponent(new URL(req.url || '/', 'http://127.0.0.1').pathname);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Bad Request');
    return;
  }
  if (urlPath.includes('\0') || urlPath.includes('..')) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }
  if (urlPath.endsWith('/')) urlPath += 'index.html';
  const rel = urlPath.replace(/^\/+/, '');
  const candidate = path.join(realSite, ...rel.split('/'));
  if (!fs.existsSync(candidate) || fs.lstatSync(candidate).isSymbolicLink()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }
  let target = candidate;
  if (fs.statSync(target).isDirectory()) {
    target = path.join(target, 'index.html');
    if (!fs.existsSync(target) || fs.lstatSync(target).isSymbolicLink()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
  }
  const realTarget = fs.realpathSync(target);
  if (realTarget !== realSite && !realTarget.startsWith(realSite + path.sep)) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }
  const ext = path.extname(realTarget).toLowerCase();
  const mime = MIME.get(ext) || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': mime,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  fs.createReadStream(realTarget).pipe(res);
});

server.listen(preferredPort, '127.0.0.1', () => {
  const addr = server.address();
  const url = `http://127.0.0.1:${addr.port}/`;
  console.log(`Witness static preview running at ${url}`);
  console.log(`Serving: ${realSite}`);
  console.log('Bound strictly to loopback (127.0.0.1). Press Ctrl+C to stop.');
  if (!noOpen && process.platform === 'win32') {
    execFile('cmd.exe', ['/c', 'start', '', url], { windowsHide: true }, () => {});
  }
});

const shutdown = () => {
  console.log('\nStopping Witness preview server...');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
