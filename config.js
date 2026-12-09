'use strict';
const path = require('path');
const crypto = require('crypto');
const { cleanEnv, hashProblem } = require('./auth');

function load(env = process.env) {
  const prod = env.NODE_ENV === 'production';
  let secret = env.SESSION_SECRET;
  if (!secret) {
    if (prod) throw new Error('SESSION_SECRET is required in production');
    secret = crypto.randomBytes(32).toString('hex');
    console.warn('[config] SESSION_SECRET not set; using a random one (logins reset on restart)');
  }
  if (secret.length < 32) throw new Error('SESSION_SECRET must be at least 32 characters');
  // ADMIN_USERNAME / ADMIN_PASSWORD_HASH are optional: without them, only the unlock password below works.
  const adminUser = cleanEnv(env.ADMIN_USERNAME) || 'owner';
  const adminHash = cleanEnv(env.ADMIN_PASSWORD_HASH);
  if (adminHash) {
    const bad = hashProblem(adminHash);
    if (bad) throw new Error(`ADMIN_PASSWORD_HASH is not a valid MacLink hash: ${bad}. Generate a new one with: npm run hash-password`);
  }
  return {
    port: Number(env.PORT) || 3000,
    prod,
    secret,
    adminUser,
    adminHash,
    // Other sites allowed to embed the MacLink page (e.g. your proxy). Empty = any https site, using the password.
    allowedOrigins: cleanEnv(env.ALLOWED_ORIGINS).split(',').map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean),
    // SHA-256 of the unlock password (only the hash is stored here). Set OLD_PASSWORD_SHA256 to change it, or to "off" to disable it.
    oldPasswordSha256: (() => { const v = cleanEnv(env.OLD_PASSWORD_SHA256 ?? '6c31b0e696b69294647a9c1699f42915c94fccf7c6129ce4952245d81679bb84').toLowerCase(); return /^[a-f0-9]{64}$/.test(v) ? v : ''; })(),
    dataDir: env.DATA_DIR || path.join(__dirname, '..', 'data'),
    webDir: env.WEB_DIR || path.join(__dirname, '..', '..', 'web'),
    stunUrls: (env.STUN_URLS || 'stun:stun.l.google.com:19302').split(',').map((s) => s.trim()).filter(Boolean),
    cloudflareTurn: { keyId: cleanEnv(env.CLOUDFLARE_TURN_KEY_ID || ''), token: cleanEnv(env.CLOUDFLARE_TURN_KEY_TOKEN || '') },
    turn2: {          // a second relay, e.g. Metered's free Open Relay on ports 80/443 (TURN2_URL + TURN2_SECRET)
      url: env.TURN2_URL || '',
      secret: cleanEnv(env.TURN2_SECRET || ''),
      username: cleanEnv(env.TURN2_USERNAME || ''),
      credential: cleanEnv(env.TURN2_CREDENTIAL || ''),
    },
    turn: {
      url: env.TURN_URL || '',
      secret: env.TURN_SECRET || '',
      username: env.TURN_USERNAME || '',
      credential: env.TURN_CREDENTIAL || '',
    },
  };
}

// Cloudflare TURN (free 1,000 GB/month, ports 80/443): passes last at most 48 hours, so the server asks
// Cloudflare for a fresh one every 6 hours and hands it out. If Cloudflare can't be reached, the other
// relay (TURN_URL) is still used.
let cfServers = [], cfTimer = null;
async function refreshCloudflareTurn(config, log = console) {
  const { keyId, token } = config.cloudflareTurn;
  if (!keyId || !token) return;
  try {
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`, {
      method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ ttl: 86400 }), signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) throw new Error(`Cloudflare said ${r.status} ${(await r.text()).slice(0, 200)}`);
    const j = await r.json();
    const out = [];
    for (const s of j.iceServers || []) {
      if (!s.username) continue;                                                    // STUN entries are added below anyway
      const urls = [].concat(s.urls || []).filter((u) => typeof u === 'string' && !/:53(\?|$)/.test(u)); // browsers block port 53
      if (urls.length) out.push({ urls, username: s.username, credential: s.credential });
    }
    if (!out.length) throw new Error('Cloudflare sent no TURN servers');
    cfServers = out;
    log.log(`[turn] Cloudflare relay ready (${out[0].urls.length} addresses)`);
  } catch (e) {
    log.warn('[turn] could not get a Cloudflare relay pass:', e.message);
  }
}
function startCloudflareTurn(config, log = console) {
  const { keyId, token } = config.cloudflareTurn;
  if (!keyId || !token || cfTimer) return;
  refreshCloudflareTurn(config, log);
  cfTimer = setInterval(() => refreshCloudflareTurn(config, log), 6 * 3600 * 1000);
  cfTimer.unref();
}

// STUN always; then Cloudflare TURN if set up; then TURN_URL if configured (TURN_SECRET => short-lived coturn credentials).
function iceServersFor(config, user) {
  const servers = [{ urls: config.stunUrls }, ...cfServers];
  for (const t of [config.turn, config.turn2]) {
    if (!t || !t.url) continue;
    const urls = t.url.split(',').map((x) => cleanEnv(x)).filter(Boolean);
    if (t.secret) {
      const username = `${Math.floor(Date.now() / 1000) + 6 * 3600}:${user}`;
      const credential = crypto.createHmac('sha1', t.secret).update(username).digest('base64');
      servers.push({ urls, username, credential });
    } else if (t.username) {
      servers.push({ urls, username: t.username, credential: t.credential });
    }
  }
  return servers;
}

module.exports = { load, iceServersFor, startCloudflareTurn, refreshCloudflareTurn };
