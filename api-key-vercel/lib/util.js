'use strict';
const crypto = require('node:crypto');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const splitList = (s) => String(s || '').split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
const today = () => new Date().toISOString().slice(0, 10);
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });

/** Trên Vercel, x-forwarded-for do hạ tầng Vercel đặt nên đáng tin. */
function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  const ip = xf ? String(xf).split(',')[0].trim() : req.headers['x-real-ip'] || req.socket?.remoteAddress || '';
  return String(ip).replace(/^::ffff:/, '');
}

const ipv4ToInt = (ip) => {
  const p = ip.split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return ((+p[0] << 24) | (+p[1] << 16) | (+p[2] << 8) | +p[3]) >>> 0;
};

function validIpEntry(e) {
  if (e.includes('/')) {
    const [a, n] = e.split('/');
    return ipv4ToInt(a) !== null && /^\d{1,2}$/.test(n) && Number(n) <= 32;
  }
  return ipv4ToInt(e) !== null || /^[0-9a-fA-F:]+$/.test(e);
}

function ipMatches(ip, list) {
  const n = ipv4ToInt(ip);
  return list.some((e) => {
    if (e.includes('/')) {
      if (n === null) return false;
      const [a, bits] = e.split('/');
      const mask = Number(bits) === 0 ? 0 : (~0 << (32 - Number(bits))) >>> 0;
      return ((ipv4ToInt(a) & mask) >>> 0) === ((n & mask) >>> 0);
    }
    return e.toLowerCase() === ip.toLowerCase();
  });
}

function globMatch(pattern, value) {
  const re = new RegExp('^' + pattern.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
  return re.test(value);
}

// ----- mật khẩu -----
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString('hex')}:${crypto.scryptSync(pw, salt, 64).toString('hex')}`;
}
function verifyPassword(pw, stored) {
  const [s, h] = String(stored).split(':');
  if (!s || !h) return false;
  const calc = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64);
  const want = Buffer.from(h, 'hex');
  return calc.length === want.length && crypto.timingSafeEqual(calc, want);
}
function safeEqual(a, b) {
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(String(a)).digest(), crypto.createHash('sha256').update(String(b)).digest());
}

module.exports = { sha256, splitList, today, bad, clientIp, validIpEntry, ipMatches, globMatch, hashPassword, verifyPassword, safeEqual };
