'use strict';
const cp = require('child_process');
const path = require('path');
const { keycodesFor } = require('./keymap');

const isNum = (n) => typeof n === 'number' && Number.isFinite(n);
const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));

// Validates untrusted viewer messages and converts them into helper commands.
// Pointer positions arrive normalized (0..1) and are mapped to the captured display's bounds
// (macOS: points; Windows: physical pixels). Key codes are mapped for the given platform.
function toHelperCommand(msg, bounds, platform = process.platform) {
  if (!msg || typeof msg.t !== 'string') return null;
  switch (msg.t) {
    case 'mm': case 'md': case 'mu': {
      if (!isNum(msg.x) || !isNum(msg.y)) return null;
      const cmd = {
        k: msg.t,
        x: Math.round(bounds.x + clamp(msg.x, 0, 1) * (bounds.width - 1)),
        y: Math.round(bounds.y + clamp(msg.y, 0, 1) * (bounds.height - 1)),
      };
      if (msg.t !== 'mm') {
        if (!Number.isInteger(msg.b) || msg.b < 0 || msg.b > 2) return null;
        cmd.b = msg.b;
        cmd.n = Number.isInteger(msg.n) ? clamp(msg.n, 1, 3) : 1;
      }
      return cmd;
    }
    case 'wh':
      if (!isNum(msg.dx) || !isNum(msg.dy)) return null;
      return { k: 'wh', dx: Math.round(clamp(msg.dx, -3000, 3000)), dy: Math.round(clamp(msg.dy, -3000, 3000)) };
    case 'kd': case 'ku': {
      const map = keycodesFor(platform);
      const code = Object.prototype.hasOwnProperty.call(map, msg.c) ? map[msg.c] : undefined;
      if (code === undefined) return null;
      return { k: msg.t, c: code, f: Number.isInteger(msg.f) ? msg.f & 15 : 0 };
    }
    case 'text':
      if (typeof msg.s !== 'string' || !msg.s || msg.s.length > 500) return null;
      return { k: 'text', s: msg.s };
    case 'reset':
      return { k: 'reset' };
    default:
      return null;
  }
}

class InputHelper {
  constructor(binPath, spawn = cp.spawn) { this.binPath = binPath; this.spawn = spawn; this.proc = null; }
  start() {
    if (this.proc) return;
    const p = this.spawn(this.binPath, [], { stdio: ['pipe', 'ignore', 'inherit'], windowsHide: true });
    p.on('error', (e) => { console.error('[input] helper failed:', e.message); if (this.proc === p) this.proc = null; });
    p.on('exit', () => { if (this.proc === p) this.proc = null; });
    if (p.stdin) p.stdin.on('error', () => {});
    this.proc = p;
  }
  send(cmd) {
    if (!cmd) return false;
    this.start();
    if (!this.proc || !this.proc.stdin || !this.proc.stdin.writable) return false;
    this.proc.stdin.write(JSON.stringify(cmd) + '\n');
    return true;
  }
  stop() {
    if (!this.proc) return;
    try { this.proc.stdin.write('{"k":"reset"}\n'); this.proc.stdin.end(); } catch { /* ignore */ }
    const p = this.proc; this.proc = null;
    setTimeout(() => { try { p.kill(); } catch { /* ignore */ } }, 500).unref();
  }
}

// bin/input-helper (macOS, built from helper/input-helper.swift) or bin/input-helper.exe (Windows, from helper/input-helper.cs)
const helperPath = (root, platform = process.platform) => path.join(root, 'bin', platform === 'win32' ? 'input-helper.exe' : 'input-helper');

module.exports = { toHelperCommand, InputHelper, helperPath };
