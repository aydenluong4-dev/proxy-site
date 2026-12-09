'use strict';
require('./env')();
const http = require('http');
const { WebSocketServer } = require('ws');
const { load, iceServersFor, startCloudflareTurn } = require('./config');
const { Store } = require('./store');
const { Hub } = require('./hub');
const { createApp } = require('./app');

const config = load();
startCloudflareTurn(config); // only if CLOUDFLARE_TURN_KEY_ID and CLOUDFLARE_TURN_KEY_TOKEN are set
const store = new Store(config.dataDir, config.secret);
// A computer can pair with your MacLink password (the same one you sign in with), so no pairing code is needed.
const { verifyPassword, safeEqual } = require('./auth');
const sha256hex = (s) => require('crypto').createHash('sha256').update(String(s)).digest('hex');
const checkPassword = (p) => typeof p === 'string' && p.length > 0 && (
  (!!config.adminHash && verifyPassword(p, config.adminHash)) ||
  (!!config.oldPasswordSha256 && safeEqual(sha256hex(p), config.oldPasswordSha256)));
const hub = new Hub({ store, iceFor: (user) => iceServersFor(config, user), log: (...a) => console.log('[hub]', ...a), checkPassword });
const app = createApp({ config, store, hub });
const server = http.createServer(app.handler);

const wssAgent = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
const wssViewer = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024, handleProtocols: (protocols) => (protocols.has('maclink') ? 'maclink' : false) });

function wire(ws, req, makeHandler) {
  const conn = {
    ip: app.clientIp(req),
    send: (o) => { if (ws.readyState === 1) ws.send(JSON.stringify(o)); },
    close: () => { try { ws.close(); } catch { /* ignore */ } },
  };
  const h = makeHandler(conn);
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    if (!msg || typeof msg.type !== 'string') return;
    try { h.onMessage(msg); } catch (e) { console.error('[ws]', e); }
  });
  ws.on('close', () => h.onClose());
  ws.on('error', () => {});
}

wssAgent.on('connection', (ws, req) => wire(ws, req, (conn) => hub.agentConnection(conn)));
wssViewer.on('connection', (ws, req) => {
  const user = app.userFromRequest(req);
  wire(ws, req, (conn) => hub.viewerConnection(conn, user));
});

server.on('upgrade', (req, socket, head) => {
  const reject = (code, text) => { socket.write(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\n\r\n`); socket.destroy(); };
  if (config.prod && req.headers['x-forwarded-proto'] === 'http') return reject(400, 'HTTPS required');
  const { pathname } = new URL(req.url, 'http://localhost');
  if (pathname === '/agent') {
    return wssAgent.handleUpgrade(req, socket, head, (ws) => wssAgent.emit('connection', ws, req));
  }
  if (pathname === '/viewer') {
    if (!app.sameOrigin(req) && !app.hasBearer(req)) return reject(403, 'Forbidden');
    if (!app.userFromRequest(req)) return reject(401, 'Unauthorized');
    return wssViewer.handleUpgrade(req, socket, head, (ws) => wssViewer.emit('connection', ws, req));
  }
  reject(404, 'Not Found');
});

// Keep connections alive through proxies and drop dead peers.
setInterval(() => {
  for (const wss of [wssAgent, wssViewer]) {
    for (const ws of wss.clients) {
      if (!ws.isAlive) { ws.terminate(); continue; }
      ws.isAlive = false;
      ws.ping();
    }
  }
}, 25000).unref();

server.listen(config.port, () => console.log(`[server] listening on :${config.port} (${config.prod ? 'production' : 'development'})`));
process.on('SIGTERM', () => server.close(() => process.exit(0)));
