'use strict';
// Real-browser end-to-end test. Starts the real server, drives the real web UI in headless Chromium,
// and uses a stand-in "Mac" page that performs genuine WebRTC (canvas video + data channel).
// Run:  NODE_PATH=<dir containing playwright and ws> node test/e2e.shim-run.js
const { spawn } = require('child_process');
const path = require('path'); const os = require('os'); const fs = require('fs');
const { chromium } = require('playwright');
const { hashPassword } = require('../src/auth');

const PORT = 3999, BASE = `http://127.0.0.1:${PORT}`;
const results = []; let failed = 0;
const check = (name, ok, extra = '') => { results.push(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  — ' + extra : ''}`); if (!ok) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const { AGENT_PAGE_JS } = require('./e2e-agent-page');

(async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'e2e-'));
  const server = spawn('node', ['src/index.js'], { cwd: path.join(__dirname, '..'), env: { ...process.env, PORT, SESSION_SECRET: 'e'.repeat(40), ADMIN_USERNAME: 'owner', ADMIN_PASSWORD_HASH: hashPassword('e2e-test-passphrase'), DATA_DIR: dataDir, STUN_URLS: 'stun:127.0.0.1:9' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let serverLog = ''; server.stdout.on('data', (d) => (serverLog += d)); server.stderr.on('data', (d) => (serverLog += d));
  for (let i = 0; i < 50 && !serverLog.includes('listening'); i++) await sleep(100);

  const browser = await chromium.launch({ args: ['--autoplay-policy=no-user-gesture-required', '--disable-features=WebRtcHideLocalIpsWithMdns'] });
  try {
    const vctx = await browser.newContext({ viewport: { width: 1280, height: 720 } });
    const v = await vctx.newPage();
    const consoleErrors = []; v.on('pageerror', (e) => consoleErrors.push('pageerror: ' + e.message));
    v.on('console', (m) => { if (m.type() === 'error' && !/401|WebSocket/.test(m.text())) consoleErrors.push(m.text()); });
    v.on('dialog', (d) => d.accept());

    // ---- auth
    await v.goto(BASE);
    await v.waitForSelector('#view-login:not(.hidden)');
    check('login page shown when signed out', true);
    await v.fill('#login-pass', 'wrong-password-here'); await v.click('#login-form button');
    await v.waitForFunction(() => document.querySelector('#login-error').textContent.length > 0);
    check('wrong password rejected with message', (await v.textContent('#login-error')).includes('Wrong password'));
    const wsBefore = await v.evaluate(() => new Promise((res) => { const w = new WebSocket(`ws://${location.host}/viewer`); w.onopen = () => res('open'); w.onerror = () => res('rejected'); w.onclose = () => res('rejected'); }));
    check('viewer WebSocket refused without login', wsBefore === 'rejected', wsBefore);
    await v.fill('#login-pass', 'e2e-test-passphrase'); await v.click('#login-form button');
    await v.waitForSelector('#view-dashboard:not(.hidden)');
    await v.waitForFunction(() => document.querySelector('#ws-state').textContent === 'Live');
    check('login works, dashboard shown, live socket', true);
    const cookieHdr = (await vctx.cookies()).find((c) => c.name === 'maclink_session');
    check('session cookie is HttpOnly + SameSite=Strict', cookieHdr && cookieHdr.httpOnly && cookieHdr.sameSite === 'Strict');

    // ---- pairing
    const actx = await browser.newContext(); const a = await actx.newPage();
    await a.goto(BASE + '/healthz'); await a.evaluate(AGENT_PAGE_JS);
    check('pairing with a wrong code fails', (await a.evaluate(() => A.connect('pair', 'AAAA-AAAA'))) === 'error:bad-code');
    await v.click('#btn-pair'); await v.waitForFunction(() => /^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(document.querySelector('#pair-code').textContent));
    const code = await v.textContent('#pair-code');
    await a.reload(); await a.evaluate(AGENT_PAGE_JS);
    check('pairing with the one-time code works', (await a.evaluate((c) => A.connect('pair', c), code)) === 'paired');
    const r2 = await actx.newPage(); await r2.goto(BASE + '/healthz'); await r2.evaluate(AGENT_PAGE_JS);
    check('pairing code cannot be reused', (await r2.evaluate((c) => A.connect('pair', c), code)) === 'error:bad-code');
    await v.waitForSelector('.dev .btn.primary:not([disabled])');
    check('paired Mac appears online in dashboard', (await v.textContent('.dev .name')) === 'E2E Mac');

    // ---- session + streaming
    await v.click('.dev .btn.primary');
    await v.waitForFunction(() => document.querySelector('#sess-status').textContent === 'Connected', null, { timeout: 15000 });
    check('WebRTC session connects (consent -> offer/answer -> data channel)', true, 'viewer=' + (await a.evaluate(() => A.requestedBy)));
    await v.waitForFunction(() => { const x = document.querySelector('#screen'); return x.videoWidth > 0 && x.readyState >= 2; }, null, { timeout: 10000 });
    check('live video frames are received', true);
    const res = await v.textContent('#sess-res'); check('resolution info shown', res === '640×360', res);
    const frameA = await v.evaluate(() => { const c = document.createElement('canvas'); c.width = 8; c.height = 8; const x = c.getContext('2d'); x.drawImage(document.querySelector('#screen'), 0, 0, 8, 8); return [...x.getImageData(0, 0, 1, 1).data].join(','); });
    await sleep(700);
    const frameB = await v.evaluate(() => { const c = document.createElement('canvas'); c.width = 8; c.height = 8; const x = c.getContext('2d'); x.drawImage(document.querySelector('#screen'), 0, 0, 8, 8); return [...x.getImageData(0, 0, 1, 1).data].join(','); });
    check('video content is changing (not a static image)', frameA !== frameB, `${frameA} -> ${frameB}`);
    await v.waitForFunction(() => document.querySelector('#sess-q').textContent.includes('ms') || document.querySelector('.quality').dataset.level > 0, null, { timeout: 8000 }).catch(() => {});
    const q = await v.evaluate(() => ({ level: document.querySelector('.quality').dataset.level, text: document.querySelector('#sess-q').textContent }));
    check('connection quality indicator populated', Number(q.level) > 0, JSON.stringify(q));

    // ---- input
    await v.mouse.move(640, 360); await v.mouse.move(700, 400);
    await v.mouse.down(); await v.mouse.up(); await v.mouse.click(700, 400, { clickCount: 2 });
    await v.mouse.click(700, 400, { button: 'right' });
    await v.mouse.wheel(0, 120);
    await v.keyboard.press('KeyA'); await v.keyboard.press('Control+KeyC'); await v.keyboard.press('Enter');
    await sleep(500);
    const inputs = await a.evaluate(() => A.inputs);
    const has = (f) => inputs.some(f);
    const mm = inputs.filter((i) => i.t === 'mm').pop();
    check('mouse move is sent, normalized to the video', mm && Math.abs(mm.x - (700 - 0) / 1280) < 0.2 && mm.y > 0.4 && mm.y < 0.7, JSON.stringify(mm));
    check('left click down/up sent', has((i) => i.t === 'md' && i.b === 0) && has((i) => i.t === 'mu' && i.b === 0));
    check('double-click count reaches the Mac', has((i) => i.t === 'md' && i.n === 2));
    check('right click sent', has((i) => i.t === 'md' && i.b === 2));
    check('scroll wheel sent', has((i) => i.t === 'wh' && i.dy === 120));
    check('keyboard typing sent', has((i) => i.t === 'kd' && i.c === 'KeyA') && has((i) => i.t === 'ku' && i.c === 'KeyA'));
    check('Ctrl is remapped to Cmd (Ctrl+C -> Cmd+C)', has((i) => i.t === 'kd' && i.c === 'MetaLeft') && has((i) => i.t === 'kd' && i.c === 'KeyC' && i.f === 8));
    check('Enter sent', has((i) => i.t === 'kd' && i.c === 'Enter'));

    // ---- fullscreen + quality select
    await v.selectOption('#opt-quality', 'low'); await sleep(300);
    check('quality change is sent to the Mac', (await a.evaluate(() => A.inputs)).some((i) => i.t === 'quality' && i.p === 'low'));
    await v.mouse.move(640, 2); await sleep(300); await v.click('#btn-full'); await sleep(400);
    check('fullscreen mode enters', await v.evaluate(() => !!document.fullscreenElement));
    await v.keyboard.press('Escape').catch(() => {}); await v.evaluate(() => document.fullscreenElement && document.exitFullscreen()); await sleep(200);

    // ---- reconnection after the Mac's network drops
    await a.evaluate(() => { A.ws.close(); });
    await v.waitForFunction(() => /reconnecting/i.test(document.querySelector('#overlay-text').textContent), null, { timeout: 8000 });
    check('viewer notices the Mac dropped and shows reconnecting', true);
    await sleep(1500);
    check('Mac reconnects with its saved token (no new pairing)', (await a.evaluate(() => A.connect('auth'))) === 'ready');
    await v.waitForFunction(() => document.querySelector('#sess-status').textContent === 'Connected', null, { timeout: 20000 });
    check('session auto-resumes after the interruption', true);
    // peer-level drop
    await a.evaluate(() => A.closePeer());
    await v.waitForFunction(() => /reconnecting/i.test(document.querySelector('#overlay-text').textContent), null, { timeout: 8000 });
    await v.waitForFunction(() => document.querySelector('#sess-status').textContent === 'Connected', null, { timeout: 20000 });
    check('session auto-resumes after a peer-connection drop', true);

    // ---- disconnect
    await a.evaluate(() => { A.ended = null; });
    await v.click('#btn-disc');
    await v.waitForSelector('#view-dashboard:not(.hidden)');
    await a.waitForFunction(() => A.ended !== null, null, { timeout: 5000 });
    check('Disconnect button immediately ends the session on the Mac', (await a.evaluate(() => A.ended)) === 'viewer-ended');

    // ---- deny path
    await a.evaluate(() => { A.autoAccept = false; });
    await v.waitForSelector('.dev .btn.primary:not([disabled])'); await v.click('.dev .btn.primary');
    await a.waitForFunction(() => A.sid && A.requestedBy, null, { timeout: 5000 });
    await a.evaluate(() => A.ws.send(JSON.stringify({ type: 'session-deny', sid: A.sid, reason: 'denied' })));
    await v.waitForFunction(() => document.querySelector('#dash-error').textContent.includes('denied'), null, { timeout: 5000 });
    check('Mac user can deny a request', true);

    // ---- bad token + revoke + logout
    const bad = await actx.newPage(); await bad.goto(BASE + '/healthz'); await bad.evaluate(AGENT_PAGE_JS);
    await bad.evaluate((id) => { A.creds = { deviceId: id, token: 'stolen-or-wrong' }; }, await a.evaluate(() => A.creds.deviceId));
    check('agent with a wrong token is rejected', (await bad.evaluate(() => A.connect('auth'))) === 'error:bad-credentials');
    await v.click('.dev .btn.ghost'); await a.waitForFunction(() => A.revoked, null, { timeout: 5000 });
    check('removing a device revokes it on the Mac immediately', true);
    check('revoked token can no longer authenticate', (await a.evaluate(() => A.connect('auth'))) === 'error:bad-credentials');
    await v.click('#btn-logout'); await v.waitForSelector('#view-login:not(.hidden)');
    check('sign out returns to login', true);
    check('no JS errors / CSP violations in the web app', consoleErrors.length === 0, consoleErrors.join(' | '));
  } catch (e) {
    check('E2E run completed without exception', false, e.message.split('\n')[0]);
    console.error(e);
  } finally {
    await browser.close(); server.kill();
    console.log(results.join('\n')); console.log(`\n${results.length - failed}/${results.length} passed`);
    if (failed) console.log('--- server log ---\n' + serverLog);
    process.exit(failed ? 1 : 0);
  }
})();
