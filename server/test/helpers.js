'use strict';
const os = require('os');
const fs = require('fs');
const path = require('path');
const { Store } = require('../src/store');
const { Hub } = require('../src/hub');

class Conn {
  constructor(ip = '10.0.0.1') { this.ip = ip; this.sent = []; this.closed = false; }
  send(o) { if (!this.closed) this.sent.push(o); }
  close() { this.closed = true; }
  last(type) { return [...this.sent].reverse().find((m) => m.type === type); }
  has(type) { return this.sent.some((m) => m.type === type); }
}
function tmpStore() { return new Store(fs.mkdtempSync(path.join(os.tmpdir(), 'maclink-'))); }
function makeHub(opts = {}) {
  const store = tmpStore();
  const hub = new Hub({ store, iceFor: () => [{ urls: ['stun:x'] }], ...opts });
  return { store, hub };
}
function pairAgent(hub, store, ip) {
  const { code } = store.createPairingCode();
  const conn = new Conn(ip);
  const h = hub.agentConnection(conn);
  h.onMessage({ type: 'pair', code, name: 'Test Mac' });
  const { deviceId, token } = conn.last('paired');
  return { conn, h, deviceId, token };
}
module.exports = { Conn, makeHub, pairAgent, tmpStore };
