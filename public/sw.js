// Fast proxy engine: this service worker sends every request a proxied page makes
// (pages, scripts, videos, live connections) through the server's /wisp/ relay.
importScripts("/sj/scramjet.all.js?v=5");
const { ScramjetServiceWorker } = $scramjetLoadWorker();
const scramjet = new ScramjetServiceWorker();
const CODE = "sj-code-5";                       // change the number whenever the engine's rewriting changes

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil((async () => {
  for (const k of await caches.keys()) if (k.startsWith("sj-code-") && !k.startsWith(CODE)) await caches.delete(k);
  await self.clients.claim();
})()));

// Sites' own scripts, styles and fonts that they mark as long-lived are kept after the first visit, already
// converted. Next time they load from this device: no download, no converting, much less memory and lag.
const WEEK = 7 * 864e5, MAX = 400;
const codeCache = () => caches.open(CODE + (scramjet.config && scramjet.config.flags && scramjet.config.flags.sourcemaps ? "-m" : ""));
const keepable = (r) => r.method === "GET" && ["script", "style", "font"].includes(r.destination) && !r.headers.has("range");
async function kept(req) {
  try {
    const hit = await (await codeCache()).match(req.url);
    if (hit && Date.now() - +hit.headers.get("x-sj-at") < WEEK) return hit;
  } catch (e) {}
  return null;
}
function keep(event, req, res) {
  const cc = (res.headers.get("cache-control") || "").toLowerCase(), age = +((/max-age=(\d+)/.exec(cc) || [])[1] || 0);
  if (res.status !== 200 || /no-store|no-cache|private/.test(cc) || age < 86400 || !res.body) return res;
  const h = new Headers(res.headers); h.set("x-sj-at", Date.now()); h.delete("vary"); h.delete("set-cookie");
  const [a, b] = res.body.tee();
  event.waitUntil((async () => {
    try {
      const c = await codeCache();
      await c.put(req.url, new Response(b, { status: 200, headers: h }));
      const keys = await c.keys();
      if (keys.length > MAX) for (const k of keys.slice(0, keys.length - MAX + 50)) await c.delete(k);
    } catch (e) { try { b.cancel(); } catch (x) {} }            // storage full: just don't keep it
  })());
  return new Response(a, { status: 200, statusText: res.statusText, headers: res.headers });
}

self.addEventListener("fetch", (event) => {
  // only touch requests that belong to the engine; everything else (the site itself) goes straight through
  const req = event.request, p = new URL(req.url).pathname;
  if (!p.startsWith("/scramjet/") && !p.startsWith("/sj/scramjet.wasm")) return;
  event.respondWith((async () => {
    try {
      await scramjet.loadConfig();
      if (scramjet.route(event)) {
        if (!keepable(req) || !p.startsWith("/scramjet/")) return await scramjet.fetch(event);
        return (await kept(req)) || keep(event, req, await scramjet.fetch(event));
      }
    } catch (e) {
      // engine not ready on this device: fall back to the classic proxy for this page
      if (req.mode === "navigate") {
        const raw = decodeURIComponent(p.slice("/scramjet/".length));
        return Response.redirect("/go?url=" + encodeURIComponent(raw), 302);
      }
      return new Response("", { status: 502 });
    }
    return fetch(req);
  })());
});
