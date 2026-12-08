'use strict';
/**
 * API Key Service cho Vercel (serverless) — dữ liệu lưu ở Upstash Redis.
 * Một hàm duy nhất xử lý: /api/v1/*, /admin/api/*, /health, /
 * (vercel.json rewrite các đường dẫn này về đây, kèm ?__p=<đường dẫn gốc>)
 */
const crypto = require('node:crypto');
const R = require('../lib/redis');
const U = require('../lib/util');
const { bad } = U;

const SESSION_TTL = 8 * 3600; // giây
const MAX_BODY = 100 * 1024;
const J = (s) => (s ? JSON.parse(s) : null);

// ---------- phản hồi ----------
function send(res, status, body, headers = {}) {
  const isObj = typeof body === 'object' && body !== null && !Buffer.isBuffer(body);
  res.writeHead(status, {
    'Content-Type': isObj ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(isObj ? JSON.stringify(body) : body);
}

async function readJson(req) {
  // Vercel có thể đã đọc sẵn body vào req.body
  const pre = req.body;
  if (pre !== undefined && pre !== null) {
    if (Buffer.isBuffer(pre)) return pre.length ? parse(pre.toString('utf8')) : {};
    if (typeof pre === 'string') return pre ? parse(pre) : {};
    return pre;
  }
  if (req.readableEnded) return {};
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(bad('Body quá lớn', 413)); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}
function parse(s) {
  try { return JSON.parse(s); } catch { throw bad('JSON không hợp lệ'); }
}

// ---------- nhật ký + thống kê theo giờ ----------
async function record({ status, reason, key, ip, method, endpoint, extra = [] }) {
  const ts = Date.now();
  const hour = new Date(ts).toISOString().slice(0, 13).replace(/[-T]/g, ''); // YYYYMMDDHH
  const sk = 'st:' + hour;
  const cat = status === 200 ? 'ok' : status === 429 ? 'limited' : status === 401 || status === 403 ? 'denied' : 'other';
  const cmds = [
    ...extra,
    ['LPUSH', 'logs', JSON.stringify({ ts, key_id: key?.id ?? null, key_prefix: key?.prefix ?? null, method, endpoint, ip, status, reason: reason ?? null })],
    ['LTRIM', 'logs', 0, 499],
    ['HINCRBY', sk, 'total', 1],
    ['HINCRBY', sk, cat, 1],
    ['EXPIRE', sk, 100000],
  ];
  if (key && status === 200) cmds.push(['HINCRBY', 'kstat:' + key.id, 'total', 1], ['HSET', 'kstat:' + key.id, 'last', ts]);
  await R.pipe(cmds);
}

// ====================== API CÔNG KHAI ======================
function extractKey(req) {
  const h = req.headers['x-api-key'];
  if (h) return String(h).trim();
  const a = req.headers['authorization'];
  if (a && /^Bearer\s+/i.test(a)) return a.replace(/^Bearer\s+/i, '').trim();
  return '';
}

async function authorize(req, endpoint) {
  const ip = U.clientIp(req);
  const method = req.method;
  const raw = extractKey(req);
  const first = [['HMGET', 'settings', 'enabled', 'blocked_ips']];
  if (raw) first.push(['GET', 'kh:' + U.sha256(raw)]);
  const out = await R.pipe(first);
  const [enabled, blocked] = out[0];
  const keyId = out[1];

  const fail = async (status, reason, extra = {}, key = null, refund = []) => {
    await record({ status, reason, key, ip, method, endpoint, extra: refund });
    return { ok: false, status, reason, ...extra };
  };

  if (enabled === '0') return fail(503, 'Dịch vụ đang tạm dừng (bảo trì)');
  if (U.ipMatches(ip, U.splitList(blocked))) return fail(403, 'IP bị chặn');
  if (!raw) return fail(401, 'Thiếu API key (dùng header X-API-Key hoặc Authorization: Bearer)');
  if (!keyId) return fail(401, 'API key không hợp lệ');

  const key = J(await R.cmd('HGET', 'keys', keyId));
  if (!key) return fail(401, 'API key không hợp lệ');
  const rule = J(await R.cmd('HGET', 'rules', key.rule_id));
  if (!rule) return fail(403, 'Quy tắc của khóa không còn tồn tại', {}, key);

  if (!key.active) return fail(403, 'API key đã bị vô hiệu hóa', {}, key);
  if (key.expires_at && key.expires_at < Date.now()) return fail(403, 'API key đã hết hạn', {}, key);

  const ips = U.splitList(rule.allowed_ips);
  if (ips.length && !U.ipMatches(ip, ips)) return fail(403, 'IP không nằm trong danh sách cho phép', {}, key);

  const origin = req.headers['origin'];
  const origins = U.splitList(rule.allowed_origins);
  if (origin && origins.length && !origins.includes(origin)) return fail(403, 'Origin không được phép', {}, key);

  const eps = U.splitList(rule.allowed_endpoints);
  if (eps.length && !eps.some((p) => U.globMatch(p, endpoint))) return fail(403, 'Khóa không được phép gọi endpoint này', {}, key);

  // Bộ đếm: cửa sổ cố định 60 giây + hạn mức ngày (UTC)
  const win = Math.floor(Date.now() / 60000);
  const rlKey = `rl:${key.id}:${win}`;
  const dqKey = `dq:${key.id}:${U.today()}`;
  const [rlc, , dqc] = await R.pipe([['INCR', rlKey], ['EXPIRE', rlKey, 120], ['INCR', dqKey], ['EXPIRE', dqKey, 172800]]);
  const refund = [['DECR', dqKey]];
  if (rule.rate_per_min > 0 && rlc > rule.rate_per_min) {
    const retry = 60 - Math.floor((Date.now() / 1000) % 60);
    return fail(429, 'Vượt giới hạn tốc độ', { retry }, key, refund);
  }
  if (rule.daily_quota > 0 && dqc > rule.daily_quota) return fail(429, 'Đã hết hạn mức trong ngày', { retry: 3600 }, key, refund);

  await record({ status: 200, key, ip, method, endpoint });
  return {
    ok: true, key, rule,
    rlRemaining: rule.rate_per_min > 0 ? rule.rate_per_min - rlc : null,
    quotaRemaining: rule.daily_quota > 0 ? rule.daily_quota - dqc : null,
  };
}

function corsBase(req) {
  return {
    'Access-Control-Allow-Headers': 'X-API-Key, Authorization, Content-Type',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Expose-Headers': 'X-RateLimit-Limit, X-RateLimit-Remaining, X-Quota-Remaining, Retry-After',
    'Access-Control-Allow-Origin': req.headers['origin'] || '*',
    Vary: 'Origin',
  };
}

async function handlePublic(req, res, pathname) {
  if (req.method === 'OPTIONS') return send(res, 204, '', { ...corsBase(req), 'Access-Control-Max-Age': '600' });
  const h = corsBase(req);
  const auth = await authorize(req, pathname);
  if (!auth.ok) {
    if (auth.retry) h['Retry-After'] = String(auth.retry);
    return send(res, auth.status, { ok: false, error: auth.reason }, h);
  }
  const { key, rule } = auth;
  if (auth.rlRemaining !== null) {
    h['X-RateLimit-Limit'] = String(rule.rate_per_min);
    h['X-RateLimit-Remaining'] = String(Math.max(0, auth.rlRemaining));
  }
  if (auth.quotaRemaining !== null) h['X-Quota-Remaining'] = String(Math.max(0, auth.quotaRemaining));

  if (pathname === '/api/v1/verify' && req.method === 'GET') {
    return send(res, 200, {
      ok: true, valid: true,
      key: { name: key.name, prefix: key.prefix, expires_at: key.expires_at ? new Date(key.expires_at).toISOString() : null },
      rule: { name: rule.name, rate_per_min: rule.rate_per_min, daily_quota: rule.daily_quota, quota_remaining_today: auth.quotaRemaining },
    }, h);
  }
  if (pathname === '/api/v1/ping' && req.method === 'GET')
    return send(res, 200, { ok: true, pong: true, time: new Date().toISOString() }, h);
  if (pathname === '/api/v1/echo' && req.method === 'POST')
    return send(res, 200, { ok: true, echo: await readJson(req) }, h);
  return send(res, 404, { ok: false, error: 'Không tìm thấy endpoint' }, h);
}

// ====================== ADMIN ======================
const secure = (req) => (req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '');
const cookie = (req, v, maxAge) => `sid=${v}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Strict${secure(req)}`;

async function sessionSecret() {
  const base = process.env.SESSION_SECRET || process.env.ADMIN_PASSWORD;
  if (!base) throw bad('Chưa cấu hình biến môi trường ADMIN_PASSWORD trên Vercel', 503);
  const stored = (await R.cmd('HGET', 'settings', 'admin_pw')) || '';
  // gắn mật khẩu đã lưu vào khóa ký: đổi mật khẩu thì mọi phiên cũ mất hiệu lực
  return crypto.createHash('sha256').update(`${base}|${stored}`).digest();
}
const sign = (p, secret) => crypto.createHmac('sha256', secret).update(p).digest('base64url');

async function makeToken() {
  const p = Buffer.from(JSON.stringify({ exp: Date.now() + SESSION_TTL * 1000 })).toString('base64url');
  return `${p}.${sign(p, await sessionSecret())}`;
}
async function isAdmin(req) {
  const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return false;
  const [p, s] = m[1].split('.');
  if (!p || !s) return false;
  const want = sign(p, await sessionSecret());
  if (s.length !== want.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(want))) return false;
  try { return JSON.parse(Buffer.from(p, 'base64url').toString()).exp > Date.now(); } catch { return false; }
}
async function checkPassword(pw) {
  if (typeof pw !== 'string' || !pw) return false;
  const stored = await R.cmd('HGET', 'settings', 'admin_pw');
  if (stored) return U.verifyPassword(pw, stored);
  if (!process.env.ADMIN_PASSWORD) throw bad('Chưa cấu hình biến môi trường ADMIN_PASSWORD trên Vercel', 503);
  return U.safeEqual(pw, process.env.ADMIN_PASSWORD);
}

function genKey() {
  const full = `wk_${crypto.randomBytes(32).toString('base64url')}`;
  return { full, prefix: full.slice(0, 11), hash: U.sha256(full) };
}

function validateRule(b, partial = false) {
  const out = {};
  if (!partial || b.name !== undefined) {
    const name = String(b.name || '').trim();
    if (!name || name.length > 60) throw bad('Tên quy tắc bắt buộc (tối đa 60 ký tự)');
    out.name = name;
  }
  if (b.description !== undefined) out.description = String(b.description).slice(0, 300);
  for (const f of ['rate_per_min', 'daily_quota']) {
    if (b[f] !== undefined) {
      const n = Number(b[f]);
      if (!Number.isInteger(n) || n < 0 || n > 1e9) throw bad(`${f} phải là số nguyên >= 0`);
      out[f] = n;
    }
  }
  if (b.allowed_ips !== undefined) {
    const l = U.splitList(b.allowed_ips);
    const x = l.find((e) => !U.validIpEntry(e));
    if (x) throw bad(`IP/CIDR không hợp lệ: ${x}`);
    out.allowed_ips = l.join('\n');
  }
  if (b.allowed_endpoints !== undefined) {
    const l = U.splitList(b.allowed_endpoints);
    const x = l.find((e) => !e.startsWith('/'));
    if (x) throw bad(`Endpoint phải bắt đầu bằng "/": ${x}`);
    out.allowed_endpoints = l.join('\n');
  }
  if (b.allowed_origins !== undefined) {
    const l = U.splitList(b.allowed_origins);
    const x = l.find((e) => !/^https?:\/\/[^/\s]+$/.test(e));
    if (x) throw bad(`Origin không hợp lệ (vd https://example.com): ${x}`);
    out.allowed_origins = l.join('\n');
  }
  return out;
}
function parseExpiry(v) {
  if (v === null || v === '' || v === undefined) return null;
  const t = typeof v === 'number' ? v : Date.parse(v);
  if (!Number.isFinite(t)) throw bad('Ngày hết hạn không hợp lệ');
  return t;
}

async function allRules() {
  return Object.values(R.toObj(await R.cmd('HGETALL', 'rules'))).map(J).sort((a, b) => a.id - b.id);
}
async function allKeys() {
  return Object.values(R.toObj(await R.cmd('HGETALL', 'keys'))).map(J).sort((a, b) => b.id - a.id);
}
async function newRule(v) {
  const id = Number(await R.cmd('INCR', 'seq:rule'));
  const rule = {
    id, name: v.name, description: v.description ?? '', rate_per_min: v.rate_per_min ?? 60, daily_quota: v.daily_quota ?? 1000,
    allowed_ips: v.allowed_ips ?? '', allowed_endpoints: v.allowed_endpoints ?? '', allowed_origins: v.allowed_origins ?? '', created_at: Date.now(),
  };
  await R.cmd('HSET', 'rules', id, JSON.stringify(rule));
  return rule;
}
let inited = false;
async function ensureDefaultRule() {
  if (inited) return;
  if ((await R.cmd('SET', 'init:rules', '1', 'NX')) === 'OK' && !Number(await R.cmd('HLEN', 'rules')))
    await newRule({ name: 'Mặc định', description: 'Quy tắc cơ bản cho khóa mới', rate_per_min: 60, daily_quota: 1000 });
  inited = true;
}

async function handleAdminApi(req, res, pathname, url) {
  const seg = pathname.replace(/^\/admin\/api\/?/, '').split('/').filter(Boolean);
  const method = req.method;
  if (method !== 'GET' && req.headers['x-requested-with'] !== 'admin') throw bad('Thiếu header X-Requested-With', 403);

  if (seg[0] === 'login' && method === 'POST') {
    const ip = U.clientIp(req);
    const lf = 'lf:' + ip;
    const [n] = await R.pipe([['INCR', lf], ['EXPIRE', lf, 300]]);
    if (n > 5) throw bad('Thử sai quá nhiều lần, vui lòng đợi vài phút', 429);
    const { password } = await readJson(req);
    if (!(await checkPassword(password))) throw bad('Sai mật khẩu', 401);
    await R.cmd('DEL', lf);
    return send(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, await makeToken(), SESSION_TTL) });
  }
  if (seg[0] === 'logout' && method === 'POST') return send(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, '', 0) });

  if (!(await isAdmin(req))) throw bad('Chưa đăng nhập', 401);
  await ensureDefaultRule();

  // ---- khóa ----
  if (seg[0] === 'keys') {
    if (!seg[1] && method === 'GET') {
      const [keys, rules] = [await allKeys(), await allRules()];
      const rn = Object.fromEntries(rules.map((r) => [r.id, r.name]));
      const day = U.today();
      const r = await R.pipe(keys.flatMap((k) => [['GET', `dq:${k.id}:${day}`], ['HGETALL', 'kstat:' + k.id]]));
      return send(res, 200, {
        keys: keys.map((k, i) => {
          const st = R.toObj(r[i * 2 + 1]);
          return {
            id: k.id, name: k.name, prefix: k.prefix, rule_id: k.rule_id, rule_name: rn[k.rule_id] || '(đã xóa)',
            active: k.active, expires_at: k.expires_at, note: k.note, created_at: k.created_at,
            last_used_at: st.last ? Number(st.last) : null, total_requests: Number(st.total || 0), today_count: Number(r[i * 2] || 0),
          };
        }),
      });
    }
    if (!seg[1] && method === 'POST') {
      const b = await readJson(req);
      const name = String(b.name || '').trim();
      if (!name || name.length > 80) throw bad('Tên khóa bắt buộc (tối đa 80 ký tự)');
      if (!(await R.cmd('HGET', 'rules', Number(b.rule_id)))) throw bad('Quy tắc không tồn tại');
      const { full, prefix, hash } = genKey();
      const id = Number(await R.cmd('INCR', 'seq:key'));
      const rec = { id, name, prefix, hash, rule_id: Number(b.rule_id), active: true, expires_at: parseExpiry(b.expires_at), note: String(b.note || '').slice(0, 300), created_at: Date.now() };
      await R.pipe([['SET', 'kh:' + hash, id], ['HSET', 'keys', id, JSON.stringify(rec)]]);
      return send(res, 201, { id, key: full, note: 'Chỉ hiển thị một lần — hãy sao chép ngay.' });
    }
    const id = Number(seg[1]);
    const key = J(await R.cmd('HGET', 'keys', id));
    if (!key) throw bad('Không tìm thấy khóa', 404);
    if (seg[2] === 'rotate' && method === 'POST') {
      const { full, prefix, hash } = genKey();
      const rec = { ...key, prefix, hash };
      await R.pipe([['DEL', 'kh:' + key.hash], ['SET', 'kh:' + hash, id], ['HSET', 'keys', id, JSON.stringify(rec)]]);
      return send(res, 200, { id, key: full, note: 'Khóa cũ đã mất hiệu lực. Chỉ hiển thị một lần.' });
    }
    if (!seg[2] && method === 'PATCH') {
      const b = await readJson(req);
      const name = b.name !== undefined ? String(b.name).trim() : key.name;
      if (!name || name.length > 80) throw bad('Tên khóa không hợp lệ');
      if (b.rule_id !== undefined) {
        if (!(await R.cmd('HGET', 'rules', Number(b.rule_id)))) throw bad('Quy tắc không tồn tại');
        key.rule_id = Number(b.rule_id);
      }
      key.name = name;
      if (b.active !== undefined) key.active = !!b.active;
      if (b.expires_at !== undefined) key.expires_at = parseExpiry(b.expires_at);
      if (b.note !== undefined) key.note = String(b.note).slice(0, 300);
      await R.cmd('HSET', 'keys', id, JSON.stringify(key));
      return send(res, 200, { ok: true });
    }
    if (!seg[2] && method === 'DELETE') {
      await R.pipe([['DEL', 'kh:' + key.hash], ['HDEL', 'keys', id], ['DEL', 'kstat:' + id]]);
      return send(res, 200, { ok: true });
    }
  }

  // ---- quy tắc ----
  if (seg[0] === 'rules') {
    if (!seg[1] && method === 'GET') {
      const [rules, keys] = [await allRules(), await allKeys()];
      return send(res, 200, { rules: rules.map((r) => ({ ...r, key_count: keys.filter((k) => k.rule_id === r.id).length })) });
    }
    if (!seg[1] && method === 'POST') {
      const v = validateRule(await readJson(req));
      if ((await allRules()).some((r) => r.name === v.name)) throw bad('Tên quy tắc đã tồn tại', 409);
      return send(res, 201, { id: (await newRule(v)).id });
    }
    const id = Number(seg[1]);
    const rule = J(await R.cmd('HGET', 'rules', id));
    if (!rule) throw bad('Không tìm thấy quy tắc', 404);
    if (method === 'PUT') {
      const v = { ...rule, ...validateRule(await readJson(req), true) };
      if ((await allRules()).some((r) => r.id !== id && r.name === v.name)) throw bad('Tên quy tắc đã tồn tại', 409);
      await R.cmd('HSET', 'rules', id, JSON.stringify(v));
      return send(res, 200, { ok: true });
    }
    if (method === 'DELETE') {
      const n = (await allKeys()).filter((k) => k.rule_id === id).length;
      if (n > 0) throw bad(`Quy tắc đang được ${n} khóa sử dụng — hãy chuyển các khóa sang quy tắc khác trước`, 409);
      await R.cmd('HDEL', 'rules', id);
      return send(res, 200, { ok: true });
    }
  }

  // ---- cài đặt chung ----
  if (seg[0] === 'settings') {
    if (method === 'GET') {
      const [en, bl] = await R.cmd('HMGET', 'settings', 'enabled', 'blocked_ips');
      return send(res, 200, { enabled: en !== '0', blocked_ips: bl || '' });
    }
    if (method === 'PUT') {
      const b = await readJson(req);
      const cmds = [];
      if (b.blocked_ips !== undefined) {
        const l = U.splitList(b.blocked_ips);
        const x = l.find((e) => !U.validIpEntry(e));
        if (x) throw bad(`IP/CIDR không hợp lệ: ${x}`);
        cmds.push(['HSET', 'settings', 'blocked_ips', l.join('\n')]);
      }
      if (b.enabled !== undefined) cmds.push(['HSET', 'settings', 'enabled', b.enabled ? '1' : '0']);
      await R.pipe(cmds);
      return send(res, 200, { ok: true });
    }
  }
  if (seg[0] === 'password' && method === 'POST') {
    const b = await readJson(req);
    if (!(await checkPassword(String(b.current || '')))) throw bad('Mật khẩu hiện tại sai', 401);
    if (typeof b.next !== 'string' || b.next.length < 10) throw bad('Mật khẩu mới phải từ 10 ký tự');
    await R.cmd('HSET', 'settings', 'admin_pw', U.hashPassword(b.next));
    return send(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, '', 0) });
  }

  // ---- nhật ký & thống kê ----
  if (seg[0] === 'logs' && method === 'GET') {
    const limit = Math.min(Number(url.searchParams.get('limit')) || 100, 500);
    const keyId = url.searchParams.get('key_id');
    let logs = (await R.cmd('LRANGE', 'logs', 0, 499)).map(J);
    if (keyId) logs = logs.filter((l) => l.key_id === Number(keyId));
    return send(res, 200, { logs: logs.slice(0, limit) });
  }
  if (seg[0] === 'stats' && method === 'GET') {
    const hours = Array.from({ length: 24 }, (_, i) => 'st:' + new Date(Date.now() - i * 3600000).toISOString().slice(0, 13).replace(/[-T]/g, ''));
    const rows = (await R.pipe(hours.map((h) => ['HGETALL', h]))).map(R.toObj);
    const sum = (f) => rows.reduce((a, r) => a + Number(r[f] || 0), 0);
    const keys = await allKeys();
    return send(res, 200, {
      last24h: { total: sum('total'), ok: sum('ok'), limited: sum('limited'), denied: sum('denied') },
      keys: { total: keys.length, active: keys.filter((k) => k.active).length },
    });
  }
  throw bad('Không tìm thấy', 404);
}

// ====================== ĐIỂM VÀO ======================
module.exports = async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    let p = url.searchParams.get('__p') || url.pathname;
    if (!p.startsWith('/')) p = '/' + p;
    const pathname = p.replace(/\/+$/, '') || '/';

    if (pathname === '/health') return send(res, 200, { ok: true });
    if (pathname === '/') return send(res, 200, 'API Key Service\nGọi GET /api/v1/verify với header X-API-Key.\nAdmin: /admin\n');
    if (pathname.startsWith('/admin/api')) return await handleAdminApi(req, res, pathname, url);
    if (pathname.startsWith('/api/v1/')) return await handlePublic(req, res, pathname);
    return send(res, 404, { ok: false, error: 'Không tìm thấy' });
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) send(res, status, { ok: false, error: status === 500 ? 'Lỗi máy chủ' : e.message });
  }
};
