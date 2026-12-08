'use strict';
/**
 * Client Upstash Redis (REST) — không cần thư viện, dùng fetch có sẵn của Node 18+.
 * Biến môi trường (Vercel tự thêm khi bạn gắn Upstash Redis từ Marketplace):
 *   UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN
 *   hoặc KV_REST_API_URL + KV_REST_API_TOKEN
 */
const net = require('node:net');
const tls = require('node:tls');
const fail = (msg) => Object.assign(new Error(msg), { status: 503 });

function restConf() {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
  return url && token ? { url: url.replace(/\/+$/, ''), token } : null;
}
const tcpUrl = () => process.env.REDIS_URL || '';
function conf() {
  const c = restConf();
  if (!c) throw fail('Chưa cấu hình Redis (thiếu UPSTASH_REDIS_REST_URL/TOKEN hoặc REDIS_URL)');
  return c;
}

// ---------- Redis kết nối trực tiếp qua REDIS_URL (giao thức RESP, không cần thư viện) ----------
class RedisErr { constructor(m) { this.message = m; } }
function encode(args) {
  const parts = [Buffer.from(`*${args.length}\r\n`)];
  for (const a of args) { const b = Buffer.from(String(a)); parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from('\r\n')); }
  return Buffer.concat(parts);
}
function parseOne(buf, pos) {
  if (pos >= buf.length) return null;
  const t = String.fromCharCode(buf[pos]);
  const eol = buf.indexOf('\r\n', pos);
  if (eol < 0) return null;
  const line = buf.toString('utf8', pos + 1, eol);
  const next = eol + 2;
  if (t === '+') return [line, next];
  if (t === '-') return [new RedisErr(line), next];
  if (t === ':') return [Number(line), next];
  if (t === '$') {
    const n = Number(line);
    if (n < 0) return [null, next];
    if (buf.length < next + n + 2) return null;
    return [buf.toString('utf8', next, next + n), next + n + 2];
  }
  if (t === '*') {
    const n = Number(line);
    if (n < 0) return [null, next];
    const arr = [];
    let p = next;
    for (let i = 0; i < n; i++) { const r = parseOne(buf, p); if (!r) return null; arr.push(r[0]); p = r[1]; }
    return [arr, p];
  }
  throw new Error('RESP không hợp lệ');
}
function tcpExec(cmds) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(tcpUrl()); } catch { return reject(fail('REDIS_URL không hợp lệ')); }
    const all = [];
    if (u.password) all.push(['AUTH', ...(u.username ? [decodeURIComponent(u.username)] : []), decodeURIComponent(u.password)]);
    const db = u.pathname.replace('/', '');
    if (db) all.push(['SELECT', db]);
    const skip = all.length;
    all.push(...cmds);
    const opts = { host: u.hostname, port: Number(u.port) || 6379 };
    const secure = u.protocol === 'rediss:';
    let buf = Buffer.alloc(0), pos = 0, done = false;
    const results = [];
    const finish = (err, val) => { if (done) return; done = true; sock.destroy(); err ? reject(err) : resolve(val); };
    const sock = secure ? tls.connect({ ...opts, servername: u.hostname }) : net.connect(opts);
    sock.setTimeout(8000, () => finish(fail('Redis không phản hồi (quá thời gian)')));
    sock.on('error', () => finish(fail('Không kết nối được tới Redis')));
    sock.on(secure ? 'secureConnect' : 'connect', () => sock.write(Buffer.concat(all.map(encode))));
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      try {
        for (;;) {
          const r = parseOne(buf, pos);
          if (!r) break;
          results.push(r[0]); pos = r[1];
          if (results.length === all.length) {
            const bad = results.find((x) => x instanceof RedisErr);
            return bad ? finish(fail('Redis trả lỗi: ' + bad.message)) : finish(null, results.slice(skip));
          }
        }
      } catch (e) { finish(fail(e.message)); }
    });
  });
}

async function call(path, body) {
  const { url, token } = conf();
  let r;
  try {
    r = await fetch(url + path, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    throw fail('Không kết nối được tới Redis');
  }
  const j = await r.json().catch(() => null);
  if (!r.ok || j === null) throw fail('Redis trả lỗi: ' + ((j && j.error) || r.status));
  return j;
}

const str = (args) => args.map((a) => String(a));

/** Một lệnh: cmd('GET', 'key') */
async function cmd(...args) {
  if (!restConf() && tcpUrl()) return (await tcpExec([str(args)]))[0];
  const j = await call('', str(args));
  if (j.error) throw fail('Redis trả lỗi: ' + j.error);
  return j.result;
}

/** Nhiều lệnh trong một lần gọi mạng: pipe([['INCR','a'],['GET','b']]) */
async function pipe(cmds) {
  if (!cmds.length) return [];
  if (!restConf() && tcpUrl()) return tcpExec(cmds.map(str));
  const j = await call('/pipeline', cmds.map(str));
  return j.map((x) => {
    if (x.error) throw fail('Redis trả lỗi: ' + x.error);
    return x.result;
  });
}

/** Chuyển kết quả HGETALL (mảng phẳng) thành object */
function toObj(arr) {
  const o = {};
  if (!Array.isArray(arr)) return o;
  for (let i = 0; i < arr.length; i += 2) o[arr[i]] = arr[i + 1];
  return o;
}

module.exports = { cmd, pipe, toObj };
