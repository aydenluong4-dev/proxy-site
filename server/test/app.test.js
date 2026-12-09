'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const os = require('os');
const fs = require('fs');
const path = require('path');
const { load } = require('../src/config');
const { hashPassword } = require('../src/auth');
const { Store } = require('../src/store');
const { Hub } = require('../src/hub');
const { createApp } = require('../src/app');
const { iceServersFor } = require('../src/config');

function boot(extra = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'maclink-app-'));
  const webDir = fs.mkdtempSync(path.join(os.tmpdir(), 'maclink-web-'));
  fs.writeFileSync(path.join(webDir, 'index.html'), '<h1>hi</h1>');
  const config = load({ SESSION_SECRET: 'z'.repeat(40), ADMIN_USERNAME: 'owner', ADMIN_PASSWORD_HASH: hashPassword('a-long-test-passphrase'), DATA_DIR: dataDir, WEB_DIR: webDir, ...extra });
  const store = new Store(dataDir);
  const hub = new Hub({ store, iceFor: (u) => iceServersFor(config, u) });
  const app = createApp({ config, store, hub });
  const server = http.createServer(app.handler);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    const base = `http://127.0.0.1:${server.address().port}`;
    resolve({ base, server, host: `127.0.0.1:${server.address().port}`, close: () => server.close() });
  }));
}
const post = (b, p, body, headers = {}) => fetch(b.base + p, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: b.base, ...headers }, body: JSON.stringify(body) });
const login = async (b) => (await post(b, '/api/login', { password: 'a-long-test-passphrase' }));
const rawGet = (b, p) => new Promise((resolve) => http.get({ host: '127.0.0.1', port: b.server.address().port, path: p }, (res) => { res.resume(); resolve(res.statusCode); }));

test('static files are served with security headers; path traversal blocked', async () => {
  const b = await boot();
  const r = await fetch(b.base + '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  for (const p of ['/../../../etc/passwd', '/..%2f..%2f..%2fetc%2fpasswd', '/%2e%2e/%2e%2e/etc/passwd', '/a%00b']) {
    assert.notEqual(await rawGet(b, p), 200, p);
  }
  b.close();
});

test('API requires login; bad creds rejected; good creds set a hardened cookie', async () => {
  const b = await boot({ NODE_ENV: 'production' });
  assert.equal((await fetch(b.base + '/api/me')).status, 401);
  assert.equal((await fetch(b.base + '/api/ice')).status, 401);
  assert.equal((await post(b, '/api/pairing-code', {})).status, 401);
  assert.equal((await post(b, '/api/login', { password: 'nope' })).status, 401);
  const ok = await login(b);
  assert.equal(ok.status, 200);
  const sc = ok.headers.get('set-cookie');
  for (const flag of ['HttpOnly', 'SameSite=Strict', 'Secure']) assert.ok(sc.includes(flag), flag);
  const cookie = sc.split(';')[0];
  assert.equal((await fetch(b.base + '/api/me', { headers: { cookie } })).status, 200);
  const code = await (await post(b, '/api/pairing-code', {}, { cookie })).json();
  assert.match(code.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  const out = await post(b, '/api/logout', {}, { cookie });
  assert.equal(out.status, 200);
  assert.equal((await fetch(b.base + '/api/me', { headers: { cookie } })).status, 401, 'token must be dead after logout');
  b.close();
});

test('cross-origin / origin-less state-changing requests are refused', async () => {
  const b = await boot();
  const ok = await login(b); const cookie = ok.headers.get('set-cookie').split(';')[0];
  assert.equal((await post(b, '/api/pairing-code', {}, { cookie, Origin: 'https://evil.example' })).status, 403);
  const noOrigin = await fetch(b.base + '/api/pairing-code', { method: 'POST', headers: { cookie } });
  assert.equal(noOrigin.status, 403);
  b.close();
});

test('login is rate limited', async () => {
  const b = await boot();
  for (let i = 0; i < 5; i++) assert.equal((await post(b, '/api/login', { password: 'bad' + i })).status, 401);
  assert.equal((await post(b, '/api/login', { password: 'a-long-test-passphrase' })).status, 429);
  b.close();
});

test('missing secrets fail fast; TURN credentials are time-limited and derived', () => {
  assert.throws(() => load({ NODE_ENV: 'production', ADMIN_USERNAME: 'a', ADMIN_PASSWORD_HASH: 'b' }), /SESSION_SECRET/);
  assert.doesNotThrow(() => load({ SESSION_SECRET: 'z'.repeat(40) })); // admin settings are optional
  const cfg = load({ SESSION_SECRET: 'z'.repeat(40), ADMIN_USERNAME: 'a', ADMIN_PASSWORD_HASH: hashPassword('a-long-test-passphrase'), TURN_URL: 'turn:t.example:3478', TURN_SECRET: 'shh' });
  const t = iceServersFor(cfg, 'me')[1];
  assert.ok(parseInt(t.username, 10) > Date.now() / 1000);
  assert.ok(t.credential && t.urls[0] === 'turn:t.example:3478');
});

test('embedded page on another site: CORS login returns a token, bearer works, cookies do not cross sites', async () => {
  const b = await boot();
  const O = 'https://proxy.example';
  const pre = await fetch(b.base + '/api/login', { method: 'OPTIONS', headers: { Origin: O, 'Access-Control-Request-Method': 'POST' } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), O);
  const r = await fetch(b.base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: O }, body: JSON.stringify({ password: 'a-long-test-passphrase' }) });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('set-cookie'), null);
  const { token } = await r.json();
  assert.ok(token);
  const auth = { Authorization: 'Bearer ' + token, Origin: O };
  assert.equal((await fetch(b.base + '/api/me', { headers: auth })).status, 200);
  assert.equal((await fetch(b.base + '/api/pairing-code', { method: 'POST', headers: auth })).status, 200);
  assert.equal((await fetch(b.base + '/api/pairing-code', { method: 'POST', headers: { Origin: O } })).status, 403);
  assert.equal((await fetch(b.base + '/api/me', { headers: { Authorization: 'Bearer ' + token + 'x', Origin: O } })).status, 401);
  // a real browser cookie sent from another site is still refused for changes
  const own = await login(b); const cookie = own.headers.get('set-cookie').split(';')[0];
  assert.equal((await fetch(b.base + '/api/pairing-code', { method: 'POST', headers: { cookie, Origin: O } })).status, 403);
  // logging out kills the bearer token
  await fetch(b.base + '/api/logout', { method: 'POST', headers: auth });
  assert.equal((await fetch(b.base + '/api/me', { headers: auth })).status, 401);
  b.close();
});

test('ALLOWED_ORIGINS limits which sites may embed MacLink', async () => {
  const b = await boot({ ALLOWED_ORIGINS: 'https://good.example/' });
  const post = (O) => fetch(b.base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: O }, body: JSON.stringify({ password: 'a-long-test-passphrase' }) });
  assert.equal((await post('https://good.example')).status, 200);
  assert.equal((await post('https://evil.example')).status, 403);
  b.close();
});
