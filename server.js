// Zero-dependency web proxy. Needs Node 18+.  Run: node server.js
const http = require('http'), fs = require('fs'), path = require('path');
const dns = require('dns').promises, net = require('net');
const { Readable } = require('stream');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = process.env.PORT || 8080;
const ACCESS_CODE = process.env.ACCESS_CODE || '';          // optional: require a code to use the site
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';    // testing only
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const RAW_HOSTS = new Set(['cdn.jsdelivr.net', 'data.jsdelivr.com', 'cdnjs.cloudflare.com', 'unpkg.com']);

// ---- safety: never let the proxy reach private or local addresses ----
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || a >= 224 || (a === 169 && b === 254) ||
           (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const l = ip.toLowerCase();
  return l === '::1' || l === '::' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80') || l.startsWith('::ffff:');
}
const dnsCache = new Map();   // host -> { t, addrs }: skips a DNS lookup on every request
async function lookupCached(host) {
  const hit = dnsCache.get(host);
  if (hit && Date.now() - hit.t < 60e3) return hit.addrs;
  const addrs = await dns.lookup(host, { all: true });
  if (dnsCache.size > 2000) dnsCache.clear();
  dnsCache.set(host, { t: Date.now(), addrs });
  return addrs;
}
async function checkTarget(u) {
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http and https links are supported.');
  if (ALLOW_PRIVATE) return;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = net.isIP(host) ? [{ address: host }] : await lookupCached(host);
  if (addrs.some(a => isPrivateIp(a.address))) throw new Error('That address is blocked.');
}
async function fetchFollow(u, opts, jar) {
  for (let i = 0; i < 6; i++) {
    await checkTarget(u);
    const headers = { ...opts.headers };
    if (jar) { const c = cookieHeader(jar, u.hostname); if (c) headers.cookie = c; }
    const r = await fetch(u, { ...opts, headers, redirect: 'manual' });
    if (jar) storeCookies(jar, u.hostname, r);
    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) {
      u = new URL(loc, u);
      if (opts.method === 'POST' && r.status <= 303) opts = { ...opts, method: 'GET', body: undefined };
      continue;
    }
    return { r, u };
  }
  throw new Error('Too many redirects.');
}

// ---- cookies: kept on the server per visitor, so sites that need them (search engines, logins) work ----
const jars = new Map(); // sid -> { t, cookies: Map("domain|name" -> {domain,name,value}) }
function getJar(sid) {
  let j = jars.get(sid);
  if (!j) { if (jars.size >= 500) jars.delete(jars.keys().next().value); j = { t: 0, cookies: new Map() }; jars.set(sid, j); }
  j.t = Date.now(); return j;
}
setInterval(() => { const cut = Date.now() - 12 * 3600e3; for (const [k, j] of jars) if (j.t < cut) jars.delete(k); }, 3600e3).unref();
const cookieHeader = (jar, host) => [...jar.cookies.values()]
  .filter(c => host === c.domain || host.endsWith('.' + c.domain)).map(c => c.name + '=' + c.value).join('; ');
function storeCookies(jar, host, r) {
  const list = typeof r.headers.getSetCookie === 'function' ? r.headers.getSetCookie() : [];
  for (const line of list) {
    const parts = line.split(';').map(x => x.trim());
    const eq = parts[0].indexOf('='); if (eq < 1) continue;
    const name = parts[0].slice(0, eq), value = parts[0].slice(eq + 1);
    let domain = host, dead = false;
    for (const a of parts.slice(1)) {
      const [k, ...v] = a.split('='); const key = k.toLowerCase(), val = v.join('=');
      if (key === 'domain' && val) domain = val.replace(/^\./, '').toLowerCase();
      if (key === 'max-age' && Number(val) <= 0) dead = true;
      if (key === 'expires' && Date.parse(val) < Date.now()) dead = true;
    }
    if (!domain.includes('.') || (domain !== host && !host.endsWith('.' + domain))) continue;
    const id = domain + '|' + name;
    if (dead || value === '') jar.cookies.delete(id);
    else if (jar.cookies.size < 300) jar.cookies.set(id, { domain, name, value });
  }
}

// ---- rewriting ----
const SKIP = /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i;
function unwrap(u) {   // DuckDuckGo result links go through a redirect page; skip it
  if (/(^|\.)duckduckgo\.com$/.test(u.hostname) && u.pathname.startsWith('/l/')) {
    const d = u.searchParams.get('uddg');
    if (d && /^https?:\/\//i.test(d)) return d;
  }
  return u.href;
}
const P = (v, base) => {
  const t = (v || '').trim();
  if (!t || SKIP.test(t)) return v;
  try { return '/go?url=' + encodeURIComponent(unwrap(new URL(t, base))); } catch { return v; }
};
const unesc = s => s.replace(/&amp;/g, '&');
function rewriteCss(css, base) {
  return css
    .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, u) => `url(${q}${P(u, base)}${q})`)
    .replace(/@import\s+(['"])(.*?)\1/gi, (m, q, u) => `@import ${q}${P(u, base)}${q}`);
}
function clientScript(base) {
  return `<script>(function(){var B=${JSON.stringify(base)};
function P(u){try{u=String(u);if(/^(#|data:|blob:|javascript:|mailto:|tel:)/i.test(u)||u.indexOf('/go?url=')===0)return u;return '/go?url='+encodeURIComponent(new URL(u,B).href)}catch(e){return u}}
var of=window.fetch;window.fetch=function(i,o){try{if(typeof i==='string')i=P(i);else if(i&&i.url)i=new Request(P(i.url),i)}catch(e){}return of.call(this,i,o)};
var ox=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=P(u);return ox.apply(this,arguments)};
var oo=window.open;window.open=function(u){if(u){location.href=P(u);return null}return oo.apply(this,arguments)};
document.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[href]');if(!a)return;var h=a.getAttribute('href');if(h&&h.indexOf('/go?url=')!==0&&!/^(#|javascript:|mailto:|tel:)/i.test(h)){e.preventDefault();location.href=P(h)}},true);
document.addEventListener('submit',function(e){var f=e.target;if(!f||f.tagName!=='FORM')return;var a=new URL(f.getAttribute('action')||'',B);if((f.method||'get').toLowerCase()==='get'){e.preventDefault();var q=new URLSearchParams();new FormData(f).forEach(function(v,k){if(typeof v==='string')q.append(k,v)});a.search=q.toString();location.href=P(a.href)}else{f.action=P(a.href)}},true);
})();</script>`;
}
function rewriteHtml(html, base) {
  html = html
    .replace(/<meta[^>]+http-equiv=["']?content-security-policy[^>]*>/gi, '')
    .replace(/<base\b[^>]*>/gi, '')
    .replace(/\s(integrity|nonce|crossorigin)=("[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/\starget=("_blank"|'_blank'|_blank)/gi, ' target="_self"')
    .replace(/(\s(?:href|src|poster|data-src)\s*=\s*)(["'])(.*?)\2/gi, (m, a, q, v) => a + q + P(unesc(v), base) + q)
    .replace(/(\ssrcset\s*=\s*)(["'])(.*?)\2/gi, (m, a, q, v) =>
      a + q + v.split(',').map(s => { const [u, ...r] = s.trim().split(/\s+/); return [P(unesc(u), base), ...r].join(' '); }).join(', ') + q)
    .replace(/<style([^>]*)>([\s\S]*?)<\/style>/gi, (m, a, css) => `<style${a}>${rewriteCss(css, base)}</style>`);
  const inject = clientScript(base);
  return /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + inject) : inject + html;
}

// ---- DuckDuckGo Lite: the main search engine ----
// Restyle its plain results page to match the site, and hide ads.
const DDG_LITE_CSS = `<style id="gf-lite">
html{background:#f5f9ff}
body{max-width:760px;margin:0 auto!important;padding:20px 18px 70px!important;background:#f5f9ff!important;color:#14284d!important;font:16px/1.5 Inter,"Segoe UI",system-ui,sans-serif!important}
table{border-collapse:collapse!important;width:100%!important;border:0!important}
td{padding:1px 4px!important;vertical-align:top}
tr:has(.result-link) td{padding-top:18px!important}
td[valign=top]:not(.result-snippet){color:#93aed6;width:1.8em;font-size:.85rem;font-weight:700}
a{color:#1f5fbf}
a.result-link{font-size:1.1rem;font-weight:600;color:#1f5fbf!important;text-decoration:none}
a.result-link:hover{text-decoration:underline}
a.result-link:visited{color:#6a3fa8!important}
.result-snippet{color:#2b3f63!important;font-size:.93rem;line-height:1.5}
.result-snippet b{color:#14284d}
.link-text{color:#2a8a63!important;font-size:.82rem;word-break:break-all}
.timestamp{color:#7d8ca8;font-size:.8rem}
tr.result-sponsored,.result-sponsored{display:none!important}
input.query,input[name=q]{box-sizing:border-box;width:min(560px,100%);height:46px;padding:0 16px;border:2px solid #bcd2f0!important;border-radius:14px;background:#fff;color:#14284d;font:500 1rem Inter,"Segoe UI",system-ui,sans-serif;outline:0;box-shadow:0 3px 12px rgba(21,48,94,.12)}
input.query:focus,input[name=q]:focus{border-color:#2f6fd1!important;box-shadow:0 0 0 4px rgba(47,111,209,.2)}
input[type=submit],.navbutton,button{height:40px;padding:0 18px;margin:4px 2px;border:0!important;border-radius:999px;background:#2559b0!important;color:#fff!important;font:600 .9rem Inter,"Segoe UI",system-ui,sans-serif;cursor:pointer}
input[type=submit]:hover,.navbutton:hover{background:#1d4a96!important}
select{height:32px;margin:6px 4px 0 0;padding:0 8px;border:1px solid #bcd2f0;border-radius:9px;background:#fff;color:#14284d;font:500 .82rem Inter,"Segoe UI",system-ui,sans-serif}
.extra,.filters{margin-top:6px}
hr{border:0;border-top:1px solid #d3e1f5}
.next_form,.prev_form{display:inline-block;margin-top:20px}
</style>`;
const isDDG = h => /(^|\.)duckduckgo\.com$/.test(h);
const ddgBlocked = (status, html) => status === 202 || status === 403 || status === 418 ||
  /anomaly-modal|bots use DuckDuckGo too|challenge-form|unusual traffic/i.test(html);
// If DuckDuckGo refuses a search from this server, try these instead, in order.
function searchFallbacks(u) {
  const q = u.searchParams.get('q'); if (!q) return [];
  const e = encodeURIComponent(q);
  return ['https://html.duckduckgo.com/html/?q=' + e, 'https://www.mojeek.com/search?q=' + e]
    .filter(x => new URL(x).hostname !== u.hostname);
}

// ---- making searches fast ----
const SEARCH_HOSTS = new Set(['lite.duckduckgo.com', 'html.duckduckgo.com', 'www.mojeek.com', 'www.bing.com']);
const isSearch = u => SEARCH_HOSTS.has(u.hostname) && u.searchParams.has('q');
const searchCache = new Map();   // url -> { t, status, out }: the same search twice in 5 minutes is instant
function cacheGet(k) {
  const hit = searchCache.get(k);
  if (!hit) return null;
  if (Date.now() - hit.t > 5 * 60e3) { searchCache.delete(k); return null; }
  return hit;
}
function cachePut(k, status, out) {
  if (searchCache.size >= 300) searchCache.delete(searchCache.keys().next().value);
  searchCache.set(k, { t: Date.now(), status, out });
}
const WARM = { ddglite: 'https://lite.duckduckgo.com/lite/', ddg: 'https://html.duckduckgo.com/html/',
               mojeek: 'https://www.mojeek.com/', bing: 'https://www.bing.com/' };
const warmedAt = new Map();
async function handleWarm(req, res, url) {   // open the connection early; the search reuses it
  res.writeHead(204); res.end();
  const t = WARM[url.searchParams.get('e')] || WARM.ddglite;
  if (Date.now() - (warmedAt.get(t) || 0) < 15e3) return;
  warmedAt.set(t, Date.now());
  try { await checkTarget(new URL(t)); const r = await fetch(t, { method: 'HEAD', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(5000) }); await r.arrayBuffer(); } catch (e) {}
}

// ---- helpers ----
const readBody = req => new Promise(res => { const c = []; req.on('data', d => c.push(d)); req.on('end', () => res(Buffer.concat(c))); });
const page = (code, msg) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${code}</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;font-family:Inter,'Segoe UI',system-ui,sans-serif;background:linear-gradient(180deg,#f2f7ff,#cfe0f8);color:#15305e;padding:20px;box-sizing:border-box">
<div style="max-width:440px;width:100%;background:#fff;border-radius:22px;padding:34px 28px 28px;text-align:center;box-shadow:0 10px 34px rgba(21,48,94,.22)">
<div style="width:58px;height:58px;margin:0 auto 14px;border-radius:18px;display:grid;place-items:center;font-size:28px;color:#fff;background:#c8323f">&#9825;&#xFE0E;</div>
<h2 style="margin:0 0 8px;font-size:1.35rem">${code}</h2>
<p style="margin:0 0 22px;line-height:1.5;color:#3d5a8a">${String(msg).replace(/[<&]/g, '')}</p>
<a href="javascript:history.back()" style="display:inline-block;padding:11px 24px;border-radius:999px;background:#2559b0;color:#fff;font-weight:600;text-decoration:none">Go back</a>
</div></body></html>`;
function sendText(req, res, status, type, body, extra = {}) {
  const h = { 'content-type': type, ...extra };
  if (/\bgzip\b/.test(req.headers['accept-encoding'] || '') && body.length > 1024) {
    h['content-encoding'] = 'gzip'; h['vary'] = 'Accept-Encoding';
    body = zlib.gzipSync(body, { level: 5 });
  }
  res.writeHead(status, h); res.end(body);
}
function sendStream(res, r, extra = {}) {
  const h = { 'content-type': r.headers.get('content-type') || 'application/octet-stream', ...extra };
  res.writeHead(r.status, h);
  if (r.body) Readable.fromWeb(r.body).pipe(res); else res.end();
}

async function handleGo(req, res, url) {
  const target = new URL(url.searchParams.get('url') || '');
  const opts = { method: req.method === 'POST' ? 'POST' : 'GET',
    headers: { 'user-agent': UA, 'accept': req.headers.accept || '*/*', 'accept-language': 'en-US,en;q=0.9' } };
  if (opts.method === 'POST') {
    opts.body = await readBody(req);
    if (req.headers['content-type']) opts.headers['content-type'] = req.headers['content-type'];
    opts.headers.origin = target.origin;            // many forms (like DDG Lite's "Next page") check these
    opts.headers.referer = target.origin + '/';
  } else if (isDDG(target.hostname)) opts.headers.referer = target.origin + '/';
  const m = /(?:^|;\s*)sid=([a-f0-9-]{36})/.exec(req.headers.cookie || '');
  const sid = m ? m[1] : crypto.randomUUID();
  const extra = m ? {} : { 'set-cookie': 'sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax' };
  const search = opts.method === 'GET' && isSearch(target);
  if (search) {
    const hit = cacheGet(target.href);
    if (hit) return sendText(req, res, hit.status, 'text/html; charset=utf-8', hit.out, extra);
  }
  let r, u, html = null, failed = false;
  try {
    // a search gets 6 seconds; if DuckDuckGo is slow or down we move on instead of hanging
    ({ r, u } = await fetchFollow(target, search ? { ...opts, signal: AbortSignal.timeout(6000) } : opts, getJar(sid)));
    if (search) html = await r.text();
  } catch (e) { if (!search || !isDDG(target.hostname)) throw e; failed = true; }
  if (search && isDDG(target.hostname) && (failed || ddgBlocked(r.status, html))) {
    for (const alt of searchFallbacks(target)) {          // DDG said no or was too slow: quietly use the next engine
      try {
        const au = new URL(alt);
        const a = await fetchFollow(au, { method: 'GET', headers: { ...opts.headers, referer: au.origin + '/' }, signal: AbortSignal.timeout(7000) }, getJar(sid));
        const t = await a.r.text();
        if (a.r.ok && !(isDDG(a.u.hostname) && ddgBlocked(a.r.status, t))) { r = a.r; u = a.u; html = t; failed = false; break; }
      } catch (e) { /* try the next one */ }
    }
    if (failed) throw new Error('The search engines did not answer in time. Try again in a moment.');
  }
  const type = r.headers.get('content-type') || '';
  if (/text\/html/i.test(type)) {
    if (html === null) html = await r.text();
    let out = rewriteHtml(html, u.href);
    if (u.hostname === 'lite.duckduckgo.com') out = out.replace(/<\/head>/i, DDG_LITE_CSS + '</head>');
    const status = r.status === 202 ? 200 : r.status;
    if (search && status === 200 && !(isDDG(u.hostname) && ddgBlocked(r.status, html))) cachePut(target.href, status, out);
    sendText(req, res, status, 'text/html; charset=utf-8', out, extra);
  } else if (/text\/css/i.test(type)) {
    sendText(req, res, r.status, type, rewriteCss(await r.text(), u.href), extra);
  } else sendStream(res, r, extra);
}
async function handleRaw(req, res, url) {
  const target = new URL(url.searchParams.get('url') || '');
  if (!RAW_HOSTS.has(target.hostname)) { res.writeHead(403); return res.end('Not allowed'); }
  const { r } = await fetchFollow(target, { method: 'GET', headers: { 'user-agent': UA } });
  sendStream(res, r, { 'cache-control': 'public, max-age=3600' });
}

// ---- "Online: N" counter: each open page checks in every 30 seconds ----
const seen = new Map();   // visitor id -> last check-in time
function handlePing(req, res, url) {
  const id = url.searchParams.get('id') || '', now = Date.now();
  if (/^[a-z0-9]{8,40}$/.test(id) && (seen.has(id) || seen.size < 20000)) seen.set(id, now);
  for (const [k, t] of seen) if (now - t > 75e3) seen.delete(k);
  res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify({ online: Math.max(1, seen.size) }));
}

async function handleIcon(req, res, url) {
  const d = (url.searchParams.get('d') || '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) { res.writeHead(400); return res.end('bad'); }
  const srcs = ['https://www.google.com/s2/favicons?domain=' + d + '&sz=128', 'https://icons.duckduckgo.com/ip3/' + d + '.ico'];
  for (const src of srcs) {
    try {
      const r = await fetch(src, { headers: { 'user-agent': UA } });
      if (r.ok && r.body) return sendStream(res, r, { 'cache-control': 'public, max-age=86400' });
    } catch (e) { /* try next source */ }
  }
  res.writeHead(404); res.end('none');
}

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (ACCESS_CODE) {
      const ok = (req.headers.cookie || '').includes('ac=' + encodeURIComponent(ACCESS_CODE));
      if (!ok) {
        if (url.searchParams.get('code') === ACCESS_CODE) {
          res.writeHead(302, { 'set-cookie': 'ac=' + encodeURIComponent(ACCESS_CODE) + '; Path=/; HttpOnly; SameSite=Lax', location: '/' });
          return res.end();
        }
        res.writeHead(401, { 'content-type': 'text/html' });
        return res.end(page('Access code needed', 'Add ?code=YOUR_CODE to the address.'));
      }
    }
    if (url.pathname === '/' || url.pathname === '/index.html') {
      const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8').replace('window.PROXY_MODE=false', 'window.PROXY_MODE=true').replace('window.CDN_VIA_PROXY=false', 'window.CDN_VIA_PROXY=true');
      return sendText(req, res, 200, 'text/html; charset=utf-8', html);
    }
    if (url.pathname.startsWith('/g/')) {            // games you host yourself (public/games/*.html)
      const name = url.pathname.slice(3), file = path.join(__dirname, 'public', 'games', name);
      if (!/^[a-z0-9-]+\.html$/.test(name) || !fs.existsSync(file)) { res.writeHead(404, { 'content-type': 'text/html' }); return res.end(page('Not found', 'That game does not exist.')); }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=3600' });
      return res.end(fs.readFileSync(file));
    }
    if (url.pathname === '/go') return await handleGo(req, res, url);
    if (url.pathname === '/raw') return await handleRaw(req, res, url);
    if (url.pathname === '/icon') return await handleIcon(req, res, url);
    if (url.pathname === '/ping') return handlePing(req, res, url);
    if (url.pathname === '/warm') return handleWarm(req, res, url);
    res.writeHead(404, { 'content-type': 'text/html' }); res.end(page('Not found', 'That page does not exist.'));
  } catch (e) {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/html' });
    res.end(page('Could not load that page', e.message || 'Unknown error'));
  }
}).listen(PORT, () => console.log('Running at http://localhost:' + PORT));
