'use strict';
// Máy chủ cục bộ mô phỏng vercel.json (rewrite) để chạy thử hàm api/index.js
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const handler = require('../api/index.js');

http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const p = u.pathname.replace(/\/+$/, '') || '/';
  if (p === '/admin') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(path.join(__dirname, '../public/admin.html')));
  }
  if (p === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(path.join(__dirname, '../public/index.html')));
  }
  if (/^\/(admin\/api|user\/api|api\/v1)(\/|$)/.test(p) || p === '/health') {
    u.searchParams.set('__p', p);
    req.url = '/api/index?' + u.searchParams;
    if (process.env.PARSE_BODY === '1' && req.method !== 'GET') { // mô phỏng req.body do Vercel đọc sẵn
      let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => { try { req.body = b ? JSON.parse(b) : undefined; } catch { req.body = b; } handler(req, res); });
      return;
    }
    return handler(req, res);
  }
  res.writeHead(404); res.end('Not found');
}).listen(Number(process.env.PORT || 3456), '127.0.0.1');
