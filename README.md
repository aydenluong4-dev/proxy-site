# MacLink — control your Mac or Windows PC from a Chromebook (browser)

* `/server`    Node.js: login, one-time pairing, WebRTC signaling (WebSockets). Hosted on Render.
* `/web`       The website (login, dashboard, live viewer). Served by the server.
* `/mac-agent` Electron app that runs on your Mac (menu bar, Swift input helper) **or Windows PC** (system tray, C# input helper) and dials *out* to the server. The folder name is historical; the same app runs on both.
* `/docs`      SETUP.md (install + Render), SECURITY.md, TESTING.md (what was and was not tested — read this).

Screen video and input go **peer-to-peer over WebRTC (DTLS-encrypted)**; the server only relays connection setup.
Nothing on your Mac or PC listens on a port.
