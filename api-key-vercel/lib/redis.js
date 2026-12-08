'use strict';
/**
 * Client Upstash Redis (REST) — không cần thư viện, dùng fetch có sẵn của Node 18+.
 * Biến môi trường (Vercel tự thêm khi bạn gắn Upstash Redis từ Marketplace):
 *   UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN
 *   hoặc KV_REST_API_URL + KV_REST_API_TOKEN
 */
const fail = (msg) => Object.assign(new Error(msg), { status: 503 });

function conf() {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
  if (!url || !token)
    throw fail('Chưa cấu hình Upstash Redis (thiếu UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN)');
  return { url: url.replace(/\/+$/, ''), token };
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
  const j = await call('', str(args));
  if (j.error) throw fail('Redis trả lỗi: ' + j.error);
  return j.result;
}

/** Nhiều lệnh trong một lần gọi mạng: pipe([['INCR','a'],['GET','b']]) */
async function pipe(cmds) {
  if (!cmds.length) return [];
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
