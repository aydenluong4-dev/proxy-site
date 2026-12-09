'use strict';
const crypto = require('crypto');

// Stored format: scrypt.N.r.p.saltB64.hashB64  (no "$" so it is safe in shells/env dashboards)
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 });
  return ['scrypt', 16384, 8, 1, salt.toString('base64'), h.toString('base64')].join('.');
}

function verifyPassword(pw, stored) {
  try {
    const [alg, N, r, p, s, h] = String(stored).split('.');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(h, 'base64');
    const got = crypto.scryptSync(String(pw), Buffer.from(s, 'base64'), expected.length, { N: +N, r: +r, p: +p });
    return crypto.timingSafeEqual(got, expected);
  } catch {
    return false;
  }
}

// Clean up values pasted into env vars / dashboards: trim, and drop one pair of wrapping quotes.
function cleanEnv(v) {
  let s = String(v == null ? '' : v).trim();
  if (s.length >= 2 && ((s[0] === '"' && s.at(-1) === '"') || (s[0] === "'" && s.at(-1) === "'"))) s = s.slice(1, -1).trim();
  return s;
}

// Usernames are not secret: ignore surrounding whitespace and letter case ("Ratiz" == "ratiz ").
const normalizeUser = (u) => String(u == null ? '' : u).trim().toLowerCase();

// Returns null if `stored` is a well-formed hash from hashPassword(), else a short reason (never the hash itself).
function hashProblem(stored) {
  const parts = String(stored).split('.');
  if (parts.length !== 6) return `expected 6 dot-separated parts but found ${parts.length}; it was probably cut off or altered when copied`;
  const [alg, N, r, p, s, h] = parts;
  if (alg !== 'scrypt') return 'it does not start with "scrypt."';
  if (![N, r, p].every((x) => /^\d+$/.test(x) && +x > 0)) return 'the scrypt cost numbers are not valid';
  if (!s || !h || Buffer.from(h, 'base64').length < 16) return 'the salt or hash part is missing or too short';
  return null;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const mac = (body, secret) => crypto.createHmac('sha256', secret).update(body).digest('base64url');

class Sessions {
  constructor(secret, ttlMs = 12 * 3600 * 1000) {
    this.secret = secret;
    this.ttlMs = ttlMs;
    this.revoked = new Map(); // sid -> exp
  }
  create(user) {
    const payload = { u: user, sid: crypto.randomBytes(12).toString('hex'), exp: Date.now() + this.ttlMs };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${body}.${mac(body, this.secret)}`;
  }
  verify(token) {
    if (typeof token !== 'string') return null;
    const [body, sig] = token.split('.');
    if (!body || !sig) return null;
    const expected = Buffer.from(mac(body, this.secret));
    const got = Buffer.from(sig);
    if (expected.length !== got.length || !crypto.timingSafeEqual(expected, got)) return null;
    try {
      const p = JSON.parse(Buffer.from(body, 'base64url').toString());
      if (!p.exp || p.exp < Date.now() || this.revoked.has(p.sid)) return null;
      return { user: p.u, sid: p.sid, exp: p.exp };
    } catch {
      return null;
    }
  }
  revoke(token) {
    const s = this.verify(token);
    if (!s) return;
    this.revoked.set(s.sid, s.exp);
    for (const [k, exp] of this.revoked) if (exp < Date.now()) this.revoked.delete(k);
  }
}

// Counts failures only; callers check allowed() first and record() on failure.
class RateLimiter {
  constructor(max, windowMs) { this.max = max; this.windowMs = windowMs; this.hits = new Map(); }
  _recent(key) {
    const cutoff = Date.now() - this.windowMs;
    const arr = (this.hits.get(key) || []).filter((t) => t > cutoff);
    if (arr.length) this.hits.set(key, arr); else this.hits.delete(key);
    return arr;
  }
  allowed(key) { return this._recent(key).length < this.max; }
  reset(key) { this.hits.delete(key); }
  retryAfterSec(key) {
    const arr = this._recent(key);
    if (arr.length < this.max) return 0;
    return Math.max(1, Math.ceil((arr[arr.length - this.max] + this.windowMs - Date.now()) / 1000));
  }
  record(key) { const arr = this._recent(key); arr.push(Date.now()); this.hits.set(key, arr); }
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

module.exports = { hashPassword, verifyPassword, cleanEnv, normalizeUser, hashProblem, safeEqual, Sessions, RateLimiter, parseCookies };
