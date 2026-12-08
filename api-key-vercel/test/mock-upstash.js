'use strict';
// Redis giả lập giao thức REST của Upstash (chỉ các lệnh dịch vụ dùng) — chỉ để kiểm thử cục bộ.
const http = require('node:http');
const store = new Map(); // key -> {t:'s'|'h'|'l', v, exp}
const now = () => Date.now();
const get = (k) => { const e = store.get(k); if (!e) return null; if (e.exp && e.exp < now()) { store.delete(k); return null; } return e; };

function run(c) {
  const [op, k, ...a] = c; const O = op.toUpperCase();
  switch (O) {
    case 'GET': return get(k)?.v ?? null;
    case 'SET': { const nx = a.slice(1).some((x) => String(x).toUpperCase() === 'NX'); if (nx && get(k)) return null; store.set(k, { t: 's', v: String(a[0]) }); return 'OK'; }
    case 'DEL': return store.delete(k) ? 1 : 0;
    case 'INCR': case 'DECR': { const e = get(k) || { t: 's', v: '0' }; e.v = String(Number(e.v) + (O === 'INCR' ? 1 : -1)); store.set(k, e); return Number(e.v); }
    case 'EXPIRE': { const e = get(k); if (!e) return 0; e.exp = now() + Number(a[0]) * 1000; return 1; }
    case 'HSET': { let e = get(k); if (!e) { e = { t: 'h', v: new Map() }; store.set(k, e); } let n = 0; for (let i = 0; i < a.length; i += 2) { if (!e.v.has(String(a[i]))) n++; e.v.set(String(a[i]), String(a[i + 1])); } return n; }
    case 'HGET': return get(k)?.v.get(String(a[0])) ?? null;
    case 'HMGET': { const e = get(k); return a.map((f) => e?.v.get(String(f)) ?? null); }
    case 'HDEL': { const e = get(k); return e && e.v.delete(String(a[0])) ? 1 : 0; }
    case 'HLEN': return get(k)?.v.size ?? 0;
    case 'HGETALL': { const e = get(k); return e ? [...e.v].flat() : []; }
    case 'HINCRBY': { let e = get(k); if (!e) { e = { t: 'h', v: new Map() }; store.set(k, e); } const n = Number(e.v.get(String(a[0])) || 0) + Number(a[1]); e.v.set(String(a[0]), String(n)); return n; }
    case 'LPUSH': { let e = get(k); if (!e) { e = { t: 'l', v: [] }; store.set(k, e); } e.v.unshift(String(a[0])); return e.v.length; }
    case 'LTRIM': { const e = get(k); if (e) e.v = e.v.slice(Number(a[0]), Number(a[1]) + 1); return 'OK'; }
    case 'LRANGE': { const e = get(k); return e ? e.v.slice(Number(a[0]), Number(a[1]) + 1) : []; }
    default: throw new Error('ERR unknown command ' + op);
  }
}
const exec = (c) => { try { return { result: run(c) }; } catch (e) { return { error: e.message }; } };

http.createServer((req, res) => {
  if (req.url === '/__dump') {
    res.end(JSON.stringify([...store].map(([k, e]) => [k, e.t === 'h' ? [...e.v] : e.v])));
    return;
  }
  if (req.headers.authorization !== 'Bearer testtoken') { res.writeHead(401); return res.end('{"error":"unauthorized"}'); }
  let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => {
    const j = JSON.parse(b);
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(req.url === '/pipeline' ? j.map(exec) : exec(j)));
  });
}).listen(Number(process.env.MOCK_PORT || 4455), '127.0.0.1');
