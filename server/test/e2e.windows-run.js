'use strict';
// Browser end-to-end check of the website against a stand-in *Windows* agent (one that reports platform "win32").
// Run: npm run test:e2e:windows   (needs Playwright + Chromium, like test:e2e)
const { spawn } = require('child_process');
const path = require('path'); const os = require('os'); const fs = require('fs');
const { chromium } = require('playwright');
const { hashPassword } = require('../src/auth');
const { AGENT_PAGE_JS } = require('./e2e-agent-page');

const PORT = 3998, BASE = `http://127.0.0.1:${PORT}`;
let failed = 0;
const check = (name, ok, extra = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  — ' + extra : ''}`); if (!ok) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'e2e-win-'));
  const server = spawn('node', ['src/index.js'], { cwd: path.join(__dirname, '..'), env: { ...process.env, PORT, SESSION_SECRET: 'w'.repeat(40), ADMIN_USERNAME: 'owner', ADMIN_PASSWORD_HASH: hashPassword('e2e-test-passphrase'), DATA_DIR: dataDir, STUN_URLS: 'stun:127.0.0.1:9' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let serverLog = ''; server.stdout.on('data', (d) => (serverLog += d)); server.stderr.on('data', (d) => (serverLog += d));
  for (let i = 0; i < 50 && !serverLog.includes('listening'); i++) await sleep(100);
  const browser = await chromium.launch({ args: ['--autoplay-policy=no-user-gesture-required', '--disable-features=WebRtcHideLocalIpsWithMdns'] });
  try {
    const v = await (await browser.newContext({ viewport: { width: 1280, height: 720 } })).newPage();
    const errors = []; v.on('pageerror', (e) => errors.push(e.message));
    await v.goto(BASE); await v.fill('#login-pass', 'e2e-test-passphrase'); await v.click('#login-form button');
    await v.waitForFunction(() => document.querySelector('#ws-state').textContent === 'Live');
    await v.click('#btn-pair'); await v.waitForFunction(() => /^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(document.querySelector('#pair-code').textContent));
    const code = await v.textContent('#pair-code');

    const a = await (await browser.newContext()).newPage();
    await a.goto(BASE + '/healthz'); await a.evaluate(AGENT_PAGE_JS);
    await a.evaluate((c) => A.connect('pair', c), code);
    await a.evaluate(() => A.ws.send(JSON.stringify({ type: 'status', permissions: { screen: true, accessibility: true }, platform: 'win32' })));
    await v.waitForFunction(() => document.querySelector('.dev .btn.primary').textContent === 'Connect to PC', null, { timeout: 5000 }).catch(() => {});
    check('dashboard labels a Windows device "Connect to PC"', (await v.textContent('.dev .btn.primary')) === 'Connect to PC');
    check('no macOS-permission warning for Windows', !(await v.textContent('.dev .sub')).includes('macOS'));

    await v.click('.dev .btn.primary');
    await v.waitForFunction(() => document.querySelector('#sess-status').textContent === 'Connected', null, { timeout: 15000 });
    check('session connects to the Windows stand-in', true);
    check('Ctrl→⌘ toggle is hidden and off', await v.evaluate(() => document.querySelector('#opt-ctrl').closest('label').classList.contains('hidden') && !document.querySelector('#opt-ctrl').checked));
    const labels = await v.evaluate(() => [...document.querySelectorAll('[data-key][data-mod="8"]')].map((b) => b.textContent));
    check('shortcut buttons become Ctrl+C / Ctrl+V / Ctrl+W / Ctrl+T / Alt+Tab', labels.join(',') === 'Ctrl+C,Ctrl+V,Ctrl+W,Ctrl+T,Alt+Tab', labels.join(','));

    await a.evaluate(() => { A.inputs = []; });
    await v.mouse.move(640, 400); await v.keyboard.press('Control+c'); await sleep(300);
    let keys = await a.evaluate(() => A.inputs.filter((m) => m.t === 'kd').map((m) => m.c));
    check('physical Ctrl+C is sent as Ctrl (not ⌘)', keys.includes('ControlLeft') && keys.includes('KeyC') && !keys.some((c) => c.startsWith('Meta')), keys.join(','));

    await a.evaluate(() => { A.inputs = []; });
    await v.evaluate(() => document.querySelector('[data-key="KeyV"][data-mod="8"]').click()); await sleep(300);
    keys = await a.evaluate(() => A.inputs.filter((m) => m.t === 'kd').map((m) => m.c));
    check('Ctrl+V button sends ControlLeft + KeyV', keys.join(',') === 'ControlLeft,KeyV', keys.join(','));
    await a.evaluate(() => { A.inputs = []; });
    await v.evaluate(() => document.querySelector('[data-key="Tab"][data-mod="8"]').click()); await sleep(300);
    keys = await a.evaluate(() => A.inputs.filter((m) => m.t === 'kd').map((m) => m.c));
    check('Alt+Tab button sends AltLeft + Tab', keys.join(',') === 'AltLeft,Tab', keys.join(','));

    await v.click('#btn-disc');
    await sleep(500);
    check('no JS errors', errors.length === 0, errors.join(' | '));
  } catch (e) { check('unexpected error', false, e.stack); }
  finally { await browser.close(); server.kill(); }
  console.log(failed ? `\n${failed} FAILED` : '\nall passed');
  process.exit(failed ? 1 : 0);
})();
