'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('events');
const { toHelperCommand, InputHelper } = require('../src/input');
const { normalizeServerUrl, Config } = require('../src/config');

const B = { x: 100, y: 50, width: 1440, height: 900 };

test('pointer coords are mapped into the captured display bounds', () => {
  assert.deepEqual(toHelperCommand({ t: 'mm', x: 0, y: 0 }, B), { k: 'mm', x: 100, y: 50 });
  assert.deepEqual(toHelperCommand({ t: 'mm', x: 1, y: 1 }, B), { k: 'mm', x: 1539, y: 949 });
  assert.deepEqual(toHelperCommand({ t: 'mm', x: 9, y: -3 }, B), { k: 'mm', x: 1539, y: 50 }); // clamped, never leaves the display
});
test('clicks carry button and click count; bad values are rejected', () => {
  assert.deepEqual(toHelperCommand({ t: 'md', x: 0.5, y: 0.5, b: 2, n: 2 }, B), { k: 'md', x: 820, y: 500, b: 2, n: 2 });
  assert.equal(toHelperCommand({ t: 'md', x: 0.5, y: 0.5, b: 7 }, B), null);
  assert.equal(toHelperCommand({ t: 'mm', x: 'a', y: 1 }, B), null);
  assert.equal(toHelperCommand({ t: 'md', x: 0.5, y: 0.5, b: 0, n: 99 }, B).n, 3);
});
test('keys map to macOS virtual key codes; unknown keys and prototype tricks are rejected', () => {
  assert.deepEqual(toHelperCommand({ t: 'kd', c: 'KeyC', f: 8 }, B), { k: 'kd', c: 8, f: 8 });
  assert.deepEqual(toHelperCommand({ t: 'ku', c: 'ArrowLeft', f: 0 }, B), { k: 'ku', c: 123, f: 0 });
  assert.equal(toHelperCommand({ t: 'kd', c: 'NotAKey' }, B), null);
  assert.equal(toHelperCommand({ t: 'kd', c: '__proto__' }, B), null);
  assert.equal(toHelperCommand({ t: 'kd', c: 'constructor' }, B), null);
});
test('scroll is clamped; unknown message types are rejected', () => {
  assert.deepEqual(toHelperCommand({ t: 'wh', dx: 0, dy: 99999 }, B), { k: 'wh', dx: 0, dy: 3000 });
  assert.equal(toHelperCommand({ t: 'exec', cmd: 'rm -rf /' }, B), null);
  assert.equal(toHelperCommand(null, B), null);
});
test('helper receives newline-delimited JSON and is reset on stop', () => {
  const written = [];
  const proc = Object.assign(new EventEmitter(), { stdin: Object.assign(new EventEmitter(), { writable: true, write: (s) => written.push(s), end() {} }), kill() {} });
  const h = new InputHelper('/x', () => proc);
  assert.ok(h.send({ k: 'mm', x: 1, y: 2 }));
  assert.equal(written[0], '{"k":"mm","x":1,"y":2}\n');
  assert.equal(h.send(null), false);
  h.stop();
  assert.equal(written[1], '{"k":"reset"}\n');
});
test('server URL must be https (http only for localhost)', () => {
  assert.equal(normalizeServerUrl('https://app.onrender.com/').wsUrl, 'wss://app.onrender.com/agent');
  assert.equal(normalizeServerUrl('http://localhost:3000').wsUrl, 'ws://localhost:3000/agent');
  assert.throws(() => normalizeServerUrl('http://example.com'), /https/);
  assert.throws(() => normalizeServerUrl('nonsense'), /valid/);
});
test('token is stored encrypted, never in plain text', () => {
  const dir = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'agentcfg-'));
  const safe = { isEncryptionAvailable: () => true, encryptString: (s) => Buffer.from('ENC:' + s.split('').reverse().join('')), decryptString: (b) => b.toString().slice(4).split('').reverse().join('') };
  const c = new Config(dir, safe);
  c.setPairing({ wsUrl: 'wss://x/agent', deviceId: 'abcd', token: 'SECRET-TOKEN', name: 'Mac' });
  assert.ok(!require('fs').readFileSync(c.file, 'utf8').includes('SECRET-TOKEN'));
  assert.equal(new Config(dir, safe).token, 'SECRET-TOKEN');
  assert.throws(() => new Config(dir, { ...safe, isEncryptionAvailable: () => false }).setPairing({ token: 't' }), /Keychain/);
});
test('Windows: keys map to virtual-key codes, extended keys are flagged, coordinates use the given bounds', () => {
  const W = { x: 0, y: 0, width: 2880, height: 1800 }; // physical pixels at 200% scaling
  assert.deepEqual(toHelperCommand({ t: 'kd', c: 'KeyC', f: 2 }, W, 'win32'), { k: 'kd', c: 0x43, f: 2 });
  assert.equal(toHelperCommand({ t: 'kd', c: 'Digit0' }, W, 'win32').c, 0x30);
  assert.equal(toHelperCommand({ t: 'kd', c: 'F12' }, W, 'win32').c, 0x7B);
  assert.equal(toHelperCommand({ t: 'kd', c: 'ArrowLeft' }, W, 'win32').c, 0x125);
  assert.equal(toHelperCommand({ t: 'kd', c: 'Enter' }, W, 'win32').c, 0x0D);
  assert.equal(toHelperCommand({ t: 'kd', c: 'NumpadEnter' }, W, 'win32').c, 0x10D);
  assert.equal(toHelperCommand({ t: 'kd', c: 'MetaLeft' }, W, 'win32').c, 0x15B);
  assert.equal(toHelperCommand({ t: 'kd', c: '__proto__' }, W, 'win32'), null);
  assert.equal(toHelperCommand({ t: 'kd', c: 'NumpadEqual' }, W, 'win32'), null);
  assert.deepEqual(toHelperCommand({ t: 'mm', x: 1, y: 1 }, W, 'win32'), { k: 'mm', x: 2879, y: 1799 });
  // the macOS map is unchanged
  assert.equal(toHelperCommand({ t: 'kd', c: 'KeyC' }, W, 'darwin').c, 8);
});
test('every key the Mac agent accepts is also accepted on Windows (except Mac-only NumpadEqual)', () => {
  const { KEYCODES_MAC, KEYCODES_WIN } = require('../src/keymap');
  const missing = Object.keys(KEYCODES_MAC).filter((k) => !(k in KEYCODES_WIN));
  assert.deepEqual(missing, ['NumpadEqual']);
  for (const v of Object.values(KEYCODES_WIN)) assert.ok(Number.isInteger(v) && v > 0 && v <= 0x1FF);
});
test('helper binary name depends on the platform', () => {
  const { helperPath } = require('../src/input');
  const path = require('path');
  assert.equal(helperPath('/a', 'darwin'), path.join('/a', 'bin', 'input-helper'));
  assert.equal(helperPath('/a', 'win32'), path.join('/a', 'bin', 'input-helper.exe'));
});
