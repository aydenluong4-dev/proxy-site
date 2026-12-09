'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

function cleanName(n) {
  const s = String(n || '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, 40);
  return s || 'My Mac';
}

// Pairing passes are signed with SESSION_SECRET, so a paired computer is still recognised after the
// server restarts or Render wipes its files (free plan). Keep SESSION_SECRET the same to stay paired;
// changing it unpairs every computer.
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

class Store {
  constructor(dir, secret) {
    this.secret = secret || crypto.randomBytes(32).toString('hex');
    this.revoked = new Set();
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'devices.json');
    this.devices = new Map();
    this.code = null; // only one active pairing code at a time
    try {
      for (const d of JSON.parse(fs.readFileSync(this.file, 'utf8'))) {
        if (d && d.revoked) this.revoked.add(d.id); else if (d && d.id) this.devices.set(d.id, d);
      }
    } catch { /* first run */ }
  }
  _save() {
    const tmp = `${this.file}.${process.pid}.tmp`;
    const rows = [...this.devices.values(), ...[...this.revoked].map((id) => ({ id, revoked: true }))];
    try { fs.writeFileSync(tmp, JSON.stringify(rows, null, 2), { mode: 0o600 }); fs.renameSync(tmp, this.file); }
    catch (e) { console.warn('[store] could not save devices file:', e.message); }
  }
  createPairingCode(ttlMs = 10 * 60 * 1000) {
    let raw = '';
    for (let i = 0; i < 8; i++) raw += ALPHABET[crypto.randomInt(ALPHABET.length)];
    this.code = { hash: sha(raw), exp: Date.now() + ttlMs };
    return { code: `${raw.slice(0, 4)}-${raw.slice(4)}`, expiresAt: this.code.exp };
  }
  // One-time: a correct code is consumed immediately.
  consumeCode(input) {
    const c = this.code;
    if (!c || c.exp < Date.now()) { this.code = null; return false; }
    const ok = crypto.timingSafeEqual(Buffer.from(sha(normCode(input))), Buffer.from(c.hash));
    if (ok) this.code = null;
    return ok;
  }
  _sign(body) { return crypto.createHmac('sha256', this.secret).update('maclink-device.' + body).digest('base64url'); }
  addDevice(name) {
    const id = crypto.randomBytes(8).toString('hex'), createdAt = Date.now(), n = cleanName(name);
    const body = b64({ v: 1, id, n, t: createdAt, r: crypto.randomBytes(8).toString('hex') });
    const token = body + '.' + this._sign(body);
    const device = { id, name: n, tokenHash: sha(token), createdAt, lastSeen: null };
    this.devices.set(device.id, device);
    this._save();
    return { device, token };
  }
  verifyDevice(id, token) {
    id = String(id);
    if (typeof token !== 'string' || token.length > 1024 || this.revoked.has(id)) return false;
    const d = this.devices.get(id);
    if (d && d.tokenHash && crypto.timingSafeEqual(Buffer.from(sha(token)), Buffer.from(d.tokenHash))) return true;
    // Signed pass: still valid after a restart even though the devices file is gone.
    const [body, sig] = token.split('.');
    if (!body || !sig) return false;
    const want = Buffer.from(this._sign(body)), got = Buffer.from(sig);
    if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return false;
    let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString()); } catch { return false; }
    if (!p || p.v !== 1 || p.id !== id) return false;
    if (!d) { this.devices.set(id, { id, name: cleanName(p.n), tokenHash: sha(token), createdAt: p.t || Date.now(), lastSeen: null }); this._save(); }
    return true;
  }
  touch(id) { const d = this.devices.get(id); if (d) { d.lastSeen = Date.now(); this._save(); } }
  remove(id) { const had = this.devices.delete(id); this.revoked.add(String(id)); this._save(); return had; }
  list() { return [...this.devices.values()].map(({ tokenHash, ...rest }) => rest); }
}

module.exports = { Store };
