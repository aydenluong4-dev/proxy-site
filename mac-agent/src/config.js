'use strict';
const fs = require('fs');
const path = require('path');

// Only https:// servers are accepted (http:// only for localhost development).
function normalizeServerUrl(input) {
  let u;
  try { u = new URL(String(input).trim()); } catch { throw new Error('That is not a valid URL'); }
  const local = ['localhost', '127.0.0.1'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) throw new Error('The server URL must start with https://');
  return { httpUrl: u.origin, wsUrl: `${u.protocol === 'https:' ? 'wss:' : 'ws:'}//${u.host}/agent` };
}

// Device token is encrypted via Electron safeStorage (macOS Keychain / Windows DPAPI, tied to your user account).
class Config {
  constructor(dir, safeStorage) {
    this.file = path.join(dir, 'config.json');
    this.safe = safeStorage;
    this.data = {};
    try { this.data = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { /* first run */ }
  }
  _save() { fs.mkdirSync(path.dirname(this.file), { recursive: true }); fs.writeFileSync(this.file, JSON.stringify(this.data), { mode: 0o600 }); }
  get paired() { return !!(this.data.deviceId && this.data.tokenEnc && this.data.wsUrl); }
  get wsUrl() { return this.data.wsUrl; }
  get deviceId() { return this.data.deviceId; }
  get name() { return this.data.name; }
  get token() {
    if (!this.data.tokenEnc) return null;
    try { return this.safe.decryptString(Buffer.from(this.data.tokenEnc, 'base64')); } catch { return null; }
  }
  setPairing({ wsUrl, deviceId, token, name }) {
    if (!this.safe.isEncryptionAvailable()) throw new Error('Secure storage (macOS Keychain / Windows DPAPI) is unavailable; refusing to store the device token in plain text');
    this.data = { wsUrl, deviceId, name, tokenEnc: this.safe.encryptString(token).toString('base64') };
    this._save();
  }
  get unattended() { return this.data.unattended === true; }
  setUnattended(on) { this.data.unattended = !!on; this._save(); }
  clear() { this.data = {}; this._save(); }
}

module.exports = { Config, normalizeServerUrl };
