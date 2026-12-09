// Accounts for the proxy: anyone can sign up with a username + password. Signed-in people get their
// tabs, settings, AI chat and game saves stored on the server, so they come back on any device.
//
// Storage: set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN on Render (free at upstash.com) so
// accounts survive restarts. Without them, accounts live in a file that Render's free plan wipes.
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');

const UP_URL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
const UP_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const USE_UPSTASH = !!(UP_URL && UP_TOKEN);
const FILE = path.join(process.env.ACCOUNTS_DIR || path.join(__dirname, 'data'), 'accounts.json');
const MAX_DATA = 800 * 1024;                     // saved stuff per account
const COOKIE = 'gfacct', YEAR = 365 * 24 * 3600;

// ---------------------------------------------------------------- tiny key/value store
let fileDb = null;
function fileLoad() { if (!fileDb) { try { fileDb = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { fileDb = {}; } } return fileDb; }
function fileSave() { fs.mkdirSync(path.dirname(FILE), { recursive: true }); const t = FILE + '.tmp'; fs.writeFileSync(t, JSON.stringify(fileDb), { mode: 0o600 }); fs.renameSync(t, FILE); }
async function up(cmd) {
  const r = await fetch(UP_URL, { method: 'POST', headers: { authorization: 'Bearer ' + UP_TOKEN, 'content-type': 'application/json' }, body: JSON.stringify(cmd), signal: AbortSignal.timeout(8000) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error('Account storage error: ' + (j.error || r.status));
  return j.result;
}
const kv = {
  async get(k) { if (USE_UPSTASH) return up(['GET', k]); const v = fileLoad()[k]; return v === undefined ? null : v; },
  async set(k, v) { if (USE_UPSTASH) return up(['SET', k, v]); fileLoad()[k] = v; fileSave(); return 'OK'; },
  async setNew(k, v) { if (USE_UPSTASH) return (await up(['SET', k, v, 'NX'])) === 'OK'; const db = fileLoad(); if (k in db) return false; db[k] = v; fileSave(); return true; },
  async del(k) { if (USE_UPSTASH) return up(['DEL', k]); delete fileLoad()[k]; fileSave(); return 1; },
};

// ---------------------------------------------------------------- sessions (signed cookie, nothing stored)
let secret = process.env.ACCOUNTS_SECRET || '';
async function getSecret() {
  if (secret) return secret;
  const made = crypto.randomBytes(32).toString('hex');            // first run: make one and keep it in storage
  await kv.setNew('gf:secret', made).catch(() => {});
  secret = (await kv.get('gf:secret').catch(() => null)) || made;
  return secret;
}
const b64 = (s) => Buffer.from(s).toString('base64url');
async function sign(body) { return crypto.createHmac('sha256', await getSecret()).update('gf-account.' + body).digest('base64url'); }
async function makeToken(user, ver) { const body = b64(JSON.stringify({ u: user, v: ver, e: Date.now() + YEAR * 1000 })); return body + '.' + await sign(body); }
async function readToken(t) {
  if (typeof t !== 'string' || t.length > 600) return null;
  const [body, sig] = t.split('.'); if (!body || !sig) return null;
  const want = Buffer.from(await sign(body)), got = Buffer.from(sig);
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return null;
  try { const p = JSON.parse(Buffer.from(body, 'base64url').toString()); return p.e > Date.now() ? p : null; } catch { return null; }
}
function cookieOf(req) { const m = /(?:^|;\s*)gfacct=([^;]+)/.exec(req.headers.cookie || ''); return m ? decodeURIComponent(m[1]) : ''; }
const secureFlag = (req) => (req.socket && req.socket.encrypted) || String(req.headers['x-forwarded-proto'] || '').startsWith('https') ? '; Secure' : '';
const setCookie = (req, v, age) => `${COOKIE}=${encodeURIComponent(v)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secureFlag(req)}`;

// ---------------------------------------------------------------- users
const userKey = (u) => 'gf:user:' + u.toLowerCase();
const dataKey = (u) => 'gf:data:' + u.toLowerCase();
const okName = (u) => typeof u === 'string' && /^[A-Za-z0-9_.-]{3,24}$/.test(u);
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 32).toString('hex'); }
async function loadUser(name) { const v = await kv.get(userKey(name)); try { return v ? JSON.parse(v) : null; } catch { return null; } }
// Who is signed in on this request (null if nobody). Changing your password signs out every other device.
async function currentUser(req) {
  const p = await readToken(cookieOf(req)); if (!p) return null;
  const u = await loadUser(p.u).catch(() => null);
  return u && (u.ver || 0) === (p.v || 0) ? u.name : null;
}

// ---------------------------------------------------------------- abuse limits
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now(), list = (hits.get(key) || []).filter((t) => now - t < ms);
  hits.set(key, list); if (hits.size > 5000) hits.clear();
  return list.length >= max;
}
const record = (key) => hits.set(key, (hits.get(key) || []).concat(Date.now()));
const ipOf = (req) => String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || (req.socket && req.socket.remoteAddress) || '?';

// ---------------------------------------------------------------- HTTP
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('too big'), { tooBig: true })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}')); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}
function json(res, status, obj, headers = {}) { res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers }); res.end(JSON.stringify(obj)); }

async function handle(req, res, url) {
  const p = url.pathname, m = req.method;
  try {
    if (m !== 'GET' && req.headers['x-gf-account'] !== '1') return json(res, 403, { error: 'Bad request.' }); // blocks other sites' forms
    if (p === '/account/me' && m === 'GET') return json(res, 200, { user: await currentUser(req), saved: USE_UPSTASH });

    if ((p === '/account/signup' || p === '/account/login') && m === 'POST') {
      const b = await readBody(req, 4096), name = String(b.username || '').trim(), pw = String(b.password || '');
      if (!okName(name)) return json(res, 400, { error: 'Usernames are 3–24 letters, numbers, dots, dashes or underscores.' });
      if (pw.length < 6 || pw.length > 200) return json(res, 400, { error: 'Passwords need at least 6 characters.' });
      const ip = ipOf(req);
      if (p === '/account/signup') {
        if (limited('su:' + ip, 5, 3600e3) || limited('su:all', 200, 3600e3)) return json(res, 429, { error: 'Too many new accounts from here. Try again later.' });
        const salt = crypto.randomBytes(16).toString('hex');
        const made = await kv.setNew(userKey(name), JSON.stringify({ name, salt, hash: hashPw(pw, salt), ver: 0, created: Date.now() }));
        if (!made) return json(res, 409, { error: 'That username is taken.' });
        record('su:' + ip); record('su:all');
        return json(res, 200, { ok: true, user: name, saved: USE_UPSTASH }, { 'set-cookie': setCookie(req, await makeToken(name, 0), YEAR) });
      }
      const lk = 'li:' + ip + ':' + name.toLowerCase();
      if (limited(lk, 8, 900e3)) return json(res, 429, { error: 'Too many wrong passwords. Wait 15 minutes.' });
      const u = await loadUser(name);
      const ok = u && crypto.timingSafeEqual(Buffer.from(hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
      if (!ok) { record(lk); return json(res, 401, { error: 'Wrong username or password.' }); }
      hits.delete(lk);
      return json(res, 200, { ok: true, user: u.name, saved: USE_UPSTASH }, { 'set-cookie': setCookie(req, await makeToken(u.name, u.ver || 0), YEAR) });
    }
    if (p === '/account/logout' && m === 'POST') return json(res, 200, { ok: true }, { 'set-cookie': setCookie(req, '', 0) });

    const user = await currentUser(req);
    if (!user) return json(res, 401, { error: 'Not signed in.' });
    if (p === '/account/data' && m === 'GET') { const v = await kv.get(dataKey(user)); return json(res, 200, v ? JSON.parse(v) : { ts: 0, data: null }); }
    if (p === '/account/data' && m === 'PUT') {
      const b = await readBody(req, MAX_DATA + 4096);
      if (!b || typeof b.data !== 'object') return json(res, 400, { error: 'Bad data.' });
      const v = JSON.stringify({ ts: Number(b.ts) || Date.now(), data: b.data });
      if (v.length > MAX_DATA) return json(res, 413, { error: 'Too much saved data.' });
      await kv.set(dataKey(user), v);
      return json(res, 200, { ok: true });
    }
    if (p === '/account/password' && m === 'POST') {
      const b = await readBody(req, 4096), u = await loadUser(user), old = String(b.old || ''), pw = String(b.password || '');
      if (!crypto.timingSafeEqual(Buffer.from(hashPw(old, u.salt), 'hex'), Buffer.from(u.hash, 'hex'))) return json(res, 401, { error: 'Your current password is wrong.' });
      if (pw.length < 6 || pw.length > 200) return json(res, 400, { error: 'Passwords need at least 6 characters.' });
      u.salt = crypto.randomBytes(16).toString('hex'); u.hash = hashPw(pw, u.salt); u.ver = (u.ver || 0) + 1;
      await kv.set(userKey(user), JSON.stringify(u));
      return json(res, 200, { ok: true }, { 'set-cookie': setCookie(req, await makeToken(user, u.ver), YEAR) });
    }
    return json(res, 404, { error: 'Not found.' });
  } catch (e) {
    if (e.tooBig) return json(res, 413, { error: 'Too much saved data.' });
    console.error('[accounts]', e.message);
    return json(res, 500, { error: 'Accounts are not working right now.' });
  }
}

// For the home page: who is signed in and their saved stuff, so the page can restore it before it starts.
async function pageBoot(req) {
  try {
    const user = await currentUser(req);
    if (!user) return { user: null, saved: USE_UPSTASH, sync: null };
    const v = await kv.get(dataKey(user));
    return { user, saved: USE_UPSTASH, sync: v ? JSON.parse(v) : null };
  } catch (e) { console.error('[accounts]', e.message); return { user: null, saved: USE_UPSTASH, sync: null }; }
}

if (!USE_UPSTASH) console.warn('[accounts] UPSTASH_REDIS_REST_URL/TOKEN not set: accounts are kept in a file, which Render\'s free plan wipes on restart.');
module.exports = { handle, pageBoot };
