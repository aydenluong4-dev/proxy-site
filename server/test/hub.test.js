'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { Conn, makeHub, pairAgent } = require('./helpers');

test('pairing code is one-time, and wrong codes are rejected', () => {
  const { hub, store } = makeHub();
  const { code } = store.createPairingCode();
  const a = new Conn(); hub.agentConnection(a).onMessage({ type: 'pair', code, name: 'Mac' });
  assert.ok(a.has('paired'));
  const b = new Conn(); hub.agentConnection(b).onMessage({ type: 'pair', code, name: 'Evil' });
  assert.equal(b.last('error').code, 'bad-code');
  assert.ok(b.closed);
  assert.equal(store.list().length, 1);
});

test('expired pairing code is rejected', () => {
  const { hub, store } = makeHub();
  const { code } = store.createPairingCode(-1);
  const c = new Conn(); hub.agentConnection(c).onMessage({ type: 'pair', code, name: 'Mac' });
  assert.equal(c.last('error').code, 'bad-code');
});

test('code guessing is rate limited per IP', () => {
  const { hub, store } = makeHub();
  const { code } = store.createPairingCode();
  for (let i = 0; i < 8; i++) { const c = new Conn('6.6.6.6'); hub.agentConnection(c).onMessage({ type: 'pair', code: 'AAAA-AAA' + i, name: 'x' }); }
  const c = new Conn('6.6.6.6'); hub.agentConnection(c).onMessage({ type: 'pair', code, name: 'x' });
  assert.equal(c.last('error').code, 'rate-limited'); // even the correct code is refused now
  assert.equal(store.list().length, 0);
});

test('agent auth: right token ok, wrong token and revoked device rejected', () => {
  const { hub, store } = makeHub();
  const p = pairAgent(hub, store);
  const ok = new Conn(); hub.agentConnection(ok).onMessage({ type: 'auth', deviceId: p.deviceId, token: p.token });
  assert.ok(ok.has('ready'));
  const bad = new Conn(); hub.agentConnection(bad).onMessage({ type: 'auth', deviceId: p.deviceId, token: 'nope' });
  assert.equal(bad.last('error').code, 'bad-credentials');
  hub.revokeDevice(p.deviceId);
  assert.ok(ok.has('revoked') && ok.closed);
  const again = new Conn(); hub.agentConnection(again).onMessage({ type: 'auth', deviceId: p.deviceId, token: p.token });
  assert.equal(again.last('error').code, 'bad-credentials');
});

test('unauthenticated agent cannot do anything else', () => {
  const { hub } = makeHub();
  const c = new Conn(); hub.agentConnection(c).onMessage({ type: 'session-accept', sid: 'x' });
  assert.ok(c.closed);
});

test('full session: request -> accept -> signals both ways -> viewer ends', () => {
  const { hub, store } = makeHub();
  const p = pairAgent(hub, store);
  const v = new Conn(); const vh = hub.viewerConnection(v, 'alice');
  vh.onMessage({ type: 'request', deviceId: p.deviceId });
  const req = p.conn.last('session-request');
  assert.equal(req.viewer, 'alice');
  assert.ok(v.has('session-pending'));
  // signaling is blocked until the Mac user approves
  vh.onMessage({ type: 'signal', sid: req.sid, data: { sdp: 'early' } });
  assert.ok(!p.conn.has('signal'));
  p.h.onMessage({ type: 'session-accept', sid: req.sid });
  assert.ok(v.has('session-accepted'));
  p.h.onMessage({ type: 'signal', sid: req.sid, data: { sdp: 'offer' } });
  assert.deepEqual(v.last('signal').data, { sdp: 'offer' });
  vh.onMessage({ type: 'signal', sid: req.sid, data: { sdp: 'answer' } });
  assert.deepEqual(p.conn.last('signal').data, { sdp: 'answer' });
  // second viewer sees it busy
  const v2 = new Conn(); hub.viewerConnection(v2, 'bob').onMessage({ type: 'request', deviceId: p.deviceId });
  assert.equal(v2.last('session-error').code, 'busy');
  // a different viewer cannot hijack or end the session
  const intruder = hub.viewerConnection(new Conn(), 'bob');
  intruder.onMessage({ type: 'end', sid: req.sid });
  assert.ok(!p.conn.has('session-end'));
  vh.onMessage({ type: 'end', sid: req.sid });
  assert.equal(p.conn.last('session-end').sid, req.sid);
  assert.equal(hub.devicesView()[0].busy, false);
});

test('Mac user can deny', () => {
  const { hub, store } = makeHub();
  const p = pairAgent(hub, store);
  const v = new Conn(); hub.viewerConnection(v, 'alice').onMessage({ type: 'request', deviceId: p.deviceId });
  p.h.onMessage({ type: 'session-deny', sid: p.conn.last('session-request').sid, reason: 'denied' });
  assert.equal(v.last('session-denied').reason, 'denied');
  assert.equal(hub.sessions.size, 0);
});

test('request to offline device errors; agent disconnect ends session', () => {
  const { hub, store } = makeHub();
  const v0 = new Conn(); hub.viewerConnection(v0, 'a').onMessage({ type: 'request', deviceId: 'ffff' });
  assert.equal(v0.last('session-error').code, 'offline');
  const p = pairAgent(hub, store);
  const v = new Conn(); hub.viewerConnection(v, 'a').onMessage({ type: 'request', deviceId: p.deviceId });
  p.h.onMessage({ type: 'session-accept', sid: p.conn.last('session-request').sid });
  p.h.onClose();
  assert.equal(v.last('session-ended').reason, 'agent-disconnected');
  assert.equal(hub.devicesView()[0].online, false);
});

test('pending request times out', async () => {
  const { hub, store } = makeHub({ pendingMs: 20 });
  const p = pairAgent(hub, store);
  const v = new Conn(); hub.viewerConnection(v, 'a').onMessage({ type: 'request', deviceId: p.deviceId });
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(v.last('session-denied').reason, 'timeout');
  assert.ok(p.conn.has('session-end'));
  assert.equal(hub.sessions.size, 0);
});

test('viewer disconnect immediately tells the Mac to stop', () => {
  const { hub, store } = makeHub();
  const p = pairAgent(hub, store);
  const v = new Conn(); const vh = hub.viewerConnection(v, 'a'); vh.onMessage({ type: 'request', deviceId: p.deviceId });
  p.h.onMessage({ type: 'session-accept', sid: p.conn.last('session-request').sid });
  vh.onClose();
  assert.equal(p.conn.last('session-end').reason, 'viewer-left');
});

test('device list persists across restarts, tokens are stored hashed', () => {
  const { hub, store } = makeHub();
  const p = pairAgent(hub, store);
  const { Store } = require('../src/store');
  const s2 = new Store(require('path').dirname(store.file));
  assert.ok(s2.verifyDevice(p.deviceId, p.token));
  assert.ok(!require('fs').readFileSync(store.file, 'utf8').includes(p.token));
});

test('agent platform is reported to viewers; unknown platforms are ignored', () => {
  const { hub, store } = makeHub();
  const p = pairAgent(hub, store);
  const v = new Conn(); hub.viewerConnection(v, 'alice');
  assert.equal(v.last('devices').devices[0].platform, null);
  p.h.onMessage({ type: 'status', permissions: { screen: true, accessibility: true }, platform: 'win32' });
  assert.equal(v.last('devices').devices[0].platform, 'win32');
  p.h.onMessage({ type: 'status', platform: '<script>' });
  assert.equal(v.last('devices').devices[0].platform, 'win32');
});
