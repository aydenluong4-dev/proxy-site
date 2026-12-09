'use strict';
const crypto = require('crypto');
const { RateLimiter } = require('./auth');

const isStr = (v, max = 200) => typeof v === 'string' && v.length > 0 && v.length <= max;

/**
 * Socket-agnostic signaling hub. A "conn" is { ip, send(obj), close() }.
 * The server never sees screen pixels or input events: those travel peer-to-peer
 * over WebRTC (DTLS-encrypted). The hub only relays SDP/ICE and enforces who may connect to what.
 */
class Hub {
  constructor({ store, iceFor, log = () => {}, pendingMs = 60000, checkPassword = () => false }) {
    this.store = store;
    this.checkPassword = checkPassword; // pairing with the MacLink password (no code needed)
    this.iceFor = iceFor;
    this.log = log;
    this.pendingMs = pendingMs;
    this.agents = new Map();   // deviceId -> { conn, permissions, platform, sessionId }
    this.sessions = new Map(); // sid -> { id, deviceId, viewer, user, state, timer }
    this.viewers = new Set();
    this.failedPair = new RateLimiter(8, 10 * 60 * 1000);
    this.failedAuth = new RateLimiter(30, 10 * 60 * 1000);
  }

  devicesView() {
    return this.store.list().map((d) => {
      const a = this.agents.get(d.id);
      return { id: d.id, name: d.name, createdAt: d.createdAt, lastSeen: d.lastSeen, online: !!a, busy: !!(a && a.sessionId), permissions: a ? a.permissions : null, platform: a ? a.platform : null };
    });
  }
  broadcastDevices() {
    const devices = this.devicesView();
    for (const v of this.viewers) v.send({ type: 'devices', devices });
  }

  // ---------- agent side ----------
  agentConnection(conn) {
    const state = { deviceId: null };
    return {
      onMessage: (msg) => this._agentMsg(conn, state, msg),
      onClose: () => { if (state.deviceId) this._agentGone(state.deviceId, conn); },
    };
  }

  _agentMsg(conn, state, msg) {
    if (!state.deviceId) {
      if (msg.type === 'pair') {
        if (!this.failedPair.allowed(conn.ip)) { conn.send({ type: 'error', code: 'rate-limited' }); return conn.close(); }
        const secret = typeof msg.code === 'string' ? msg.code.slice(0, 200) : '';
        if (!this.store.consumeCode(secret) && !this.checkPassword(secret)) {
          this.failedPair.record(conn.ip);
          conn.send({ type: 'error', code: 'bad-code' });
          return conn.close();
        }
        const { device, token } = this.store.addDevice(msg.name);
        conn.send({ type: 'paired', deviceId: device.id, token });
        this._registerAgent(state, conn, device.id);
      } else if (msg.type === 'auth') {
        if (!this.failedAuth.allowed(conn.ip)) { conn.send({ type: 'error', code: 'rate-limited' }); return conn.close(); }
        if (!this.store.verifyDevice(msg.deviceId, msg.token)) {
          this.failedAuth.record(conn.ip);
          conn.send({ type: 'error', code: 'bad-credentials' });
          return conn.close();
        }
        conn.send({ type: 'ready' });
        this._registerAgent(state, conn, msg.deviceId);
      } else {
        conn.close();
      }
      return;
    }
    const id = state.deviceId;
    const agent = this.agents.get(id);
    if (!agent || agent.conn !== conn) return;
    const s = this.sessions.get(msg.sid);
    switch (msg.type) {
      case 'status': {
        let changed = false;
        if (msg.permissions && typeof msg.permissions === 'object') {
          agent.permissions = { screen: !!msg.permissions.screen, accessibility: !!msg.permissions.accessibility };
          changed = true;
        }
        if (msg.platform === 'darwin' || msg.platform === 'win32') { agent.platform = msg.platform; changed = true; }
        if (changed) this.broadcastDevices();
        break;
      }
      case 'session-accept':
        if (s && s.deviceId === id && s.state === 'pending') {
          s.state = 'active';
          clearTimeout(s.timer);
          s.viewer.send({ type: 'session-accepted', sid: s.id, iceServers: this.iceFor(s.user) });
        }
        break;
      case 'session-deny':
        if (s && s.deviceId === id && s.state === 'pending') {
          s.viewer.send({ type: 'session-denied', sid: s.id, reason: isStr(msg.reason, 40) ? msg.reason : 'denied' });
          this._cleanup(s);
        }
        break;
      case 'signal':
        if (s && s.deviceId === id && s.state === 'active' && msg.data && typeof msg.data === 'object') {
          s.viewer.send({ type: 'signal', sid: s.id, data: msg.data });
        }
        break;
      case 'session-end':
        if (s && s.deviceId === id) this._end(s, isStr(msg.reason, 40) ? msg.reason : 'agent-ended', 'agent');
        break;
    }
  }

  _registerAgent(state, conn, deviceId) {
    const old = this.agents.get(deviceId);
    if (old && old.conn !== conn) {
      old.conn.send({ type: 'replaced' });
      this._endAgentSessions(deviceId, 'agent-replaced');
      old.conn.close();
    }
    state.deviceId = deviceId;
    this.agents.set(deviceId, { conn, permissions: null, platform: null, sessionId: null });
    this.store.touch(deviceId);
    this.log('agent online', deviceId);
    this.broadcastDevices();
  }

  _agentGone(deviceId, conn) {
    const a = this.agents.get(deviceId);
    if (!a || a.conn !== conn) return;
    this._endAgentSessions(deviceId, 'agent-disconnected');
    this.agents.delete(deviceId);
    this.log('agent offline', deviceId);
    this.broadcastDevices();
  }

  _endAgentSessions(deviceId, reason) {
    for (const s of [...this.sessions.values()]) if (s.deviceId === deviceId) this._end(s, reason, 'server');
  }

  // ---------- viewer side ----------
  viewerConnection(conn, user) {
    this.viewers.add(conn);
    conn.send({ type: 'devices', devices: this.devicesView() });
    return {
      onMessage: (msg) => this._viewerMsg(conn, user, msg),
      onClose: () => {
        this.viewers.delete(conn);
        for (const s of [...this.sessions.values()]) if (s.viewer === conn) this._end(s, 'viewer-left', 'viewer');
      },
    };
  }

  _viewerMsg(conn, user, msg) {
    switch (msg.type) {
      case 'request': return isStr(msg.deviceId, 64) && this._request(conn, user, msg.deviceId);
      case 'signal': {
        const s = this.sessions.get(msg.sid);
        if (s && s.viewer === conn && s.state === 'active' && msg.data && typeof msg.data === 'object') {
          const a = this.agents.get(s.deviceId);
          if (a) a.conn.send({ type: 'signal', sid: s.id, data: msg.data });
        }
        break;
      }
      case 'end': {
        const s = this.sessions.get(msg.sid);
        if (s && s.viewer === conn) this._end(s, 'viewer-ended', 'viewer');
        break;
      }
    }
  }

  _request(conn, user, deviceId) {
    const a = this.agents.get(deviceId);
    if (!a) return conn.send({ type: 'session-error', code: 'offline' });
    if (a.sessionId) return conn.send({ type: 'session-error', code: 'busy' });
    const s = { id: crypto.randomBytes(12).toString('hex'), deviceId, viewer: conn, user, state: 'pending', timer: null };
    s.timer = setTimeout(() => {
      if (s.state === 'pending') {
        s.viewer.send({ type: 'session-denied', sid: s.id, reason: 'timeout' });
        this._end(s, 'timeout', 'server', true);
      }
    }, this.pendingMs);
    if (s.timer.unref) s.timer.unref();
    this.sessions.set(s.id, s);
    a.sessionId = s.id;
    a.conn.send({ type: 'session-request', sid: s.id, viewer: user, iceServers: this.iceFor(user) });
    conn.send({ type: 'session-pending', sid: s.id });
    this.broadcastDevices();
  }

  _cleanup(s) {
    clearTimeout(s.timer);
    this.sessions.delete(s.id);
    const a = this.agents.get(s.deviceId);
    if (a && a.sessionId === s.id) a.sessionId = null;
    this.broadcastDevices();
  }

  // from: who ended it, so we notify the other side(s)
  _end(s, reason, from, skipViewer = false) {
    const a = this.agents.get(s.deviceId);
    this._cleanup(s);
    if (from !== 'agent' && a) a.conn.send({ type: 'session-end', sid: s.id, reason });
    if (from !== 'viewer' && !skipViewer) s.viewer.send({ type: 'session-ended', sid: s.id, reason });
  }

  revokeDevice(id) {
    const a = this.agents.get(id);
    this._endAgentSessions(id, 'revoked');
    const had = this.store.remove(id);
    if (a) { a.conn.send({ type: 'revoked' }); a.conn.close(); this.agents.delete(id); }
    this.broadcastDevices();
    return had;
  }
}

module.exports = { Hub };
