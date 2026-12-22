// Fast proxy engine: this service worker sends every request a proxied page makes
// (pages, scripts, videos, live connections) through the server's /wisp/ relay.
importScripts("/sj/scramjet.all.js?v=3");
const { ScramjetServiceWorker } = $scramjetLoadWorker();
const scramjet = new ScramjetServiceWorker();
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (event) => {
  // only touch requests that belong to the engine; everything else (the site itself) goes straight through
  const p = new URL(event.request.url).pathname;
  if (!p.startsWith("/scramjet/") && !p.startsWith("/sj/scramjet.wasm")) return;
  event.respondWith((async () => {
    try {
      await scramjet.loadConfig();
      if (scramjet.route(event)) return await scramjet.fetch(event);
    } catch (e) {
      // engine not ready on this device: fall back to the classic proxy for this page
      if (event.request.mode === "navigate") {
        const raw = decodeURIComponent(p.slice("/scramjet/".length));
        return Response.redirect("/go?url=" + encodeURIComponent(raw), 302);
      }
      return new Response("", { status: 502 });
    }
    return fetch(event.request);
  })());
});
