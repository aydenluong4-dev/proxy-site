# What was tested — and what was not

Be skeptical of any remote-desktop project that says “works” without saying where it ran. Here is the exact status.

## Verified (automated, run during development)
**Server unit/HTTP tests** (`cd server && npm test`, 28 tests, including agent platform reporting): password hashing; session signing/expiry/revocation; one-time + expiring pairing codes; code-guess rate limiting; device auth (right/wrong/revoked token); session request→accept→signal relay; deny; timeout; agent-disconnect and viewer-disconnect teardown; hijack attempts by a second viewer; token-hash-at-rest; login rate limit; cookie flags; origin checks; CSP headers; path traversal; fail-fast on missing secrets; TURN credential derivation.

**Agent logic tests** (`cd mac-agent && npm test`, 10 tests): input validation and coordinate mapping, macOS and Windows key-code mapping (incl. prototype-key rejection and Windows extended-key flags), helper protocol and binary name per OS, https-only server URLs, token encrypted at rest. (Run with plain Node — no Electron/macOS/Windows needed.)

**Windows input helper** (`helper/input-helper.cs`): compiled at C# 5 language level (what Windows' built-in `csc.exe` accepts) with Mono on Linux, and its JSON parser and `INPUT` struct size (40 bytes on 64-bit, as Windows requires) checked there. It was **not** run on Windows.

**Real-browser end-to-end** (`cd server && npm run test:e2e`, 35 checks, headless Chromium): the real server and the real website, plus a stand-in “Mac” page that performs genuine WebRTC with an animated canvas stream. Covered: login/logout, cookie flags, refused unauthenticated socket, pairing (wrong code, one-time code, code reuse), device list, consent flow, live changing video, resolution readout, quality indicator, mouse move/click/double-click/right-click/scroll, keyboard + Ctrl→⌘ remap, quality switching, fullscreen, auto-reconnect after the Mac drops off the network and after a peer-connection drop (using saved credentials), Disconnect, deny, wrong-token rejection, revoke, no console/CSP errors.
**Windows-target browser test** (`cd server && npm run test:e2e:windows`, 9 checks): a stand-in agent reporting `win32`; checks “Connect to PC”, hidden Ctrl→⌘ toggle, Ctrl+C sent as Ctrl, Ctrl+V / Alt+Tab toolbar buttons, no JS errors. Both browser suites were re-run with the real npm `ws` package when Windows support was added.

*Caveat:* the original sandbox had no internet, so the E2E test used a small WebSocket shim (`server/test/ws-shim`) instead of the npm `ws` package. The server code is unchanged, but `ws` itself was **not** exercised here.

## NOT tested (needs your hardware) — treat as unverified
1. **Real macOS screen capture** (Electron `getUserMedia` desktop source, permission prompts).
2. **Real input injection**: the Swift helper was written but **never compiled or run** (no macOS here). Scroll direction, modifier handling and double-click behaviour are unverified.
3. The Electron app itself: tray menu, pairing window, consent dialog, Keychain storage, launch-at-login.
4. Deployment on Render, and behavior over real internet/NAT/TURN.
5. The actual Acer Chromebook / ChromeOS (Keyboard Lock, shortcut interception) — only desktop Chromium was used.
6. Long sessions, high-DPI/Retina scaling, multiple displays (primary only by design).
7. **Everything on real Windows**: `npm install` building `bin\input-helper.exe`, the tray icon, consent dialog coming to the front, screen capture, SendInput mouse/keyboard/scroll/Unicode text, pointer accuracy with 125–200 % display scaling, DPAPI token storage, launch at login.

## Manual acceptance checklist (do this on your Mac + Chromebook)
- [ ] `npm install` in `mac-agent` finishes and creates `bin/input-helper`
- [ ] Menu-bar icon appears; permission prompts appear and, once granted, “Check permissions” shows both granted
- [ ] Pair with a code; the code fails on second use
- [ ] Chromebook: Connect → Allow dialog appears → desktop visible, text readable
- [ ] Mouse lands exactly where the pointer is (check all four screen corners)
- [ ] Click, double-click (opens a folder), right-click, drag a window, scroll a web page (flip scroll if reversed)
- [ ] Type text; ⌘-shortcuts via Ctrl; Space/Enter/arrows/Backspace/Delete
- [ ] Switch apps (⌘Tab via fullscreen), open Spotlight (⌘Space)
- [ ] Turn Wi-Fi off on the Mac for ~10 s, back on → session resumes without re-pairing
- [ ] Disconnect button and “Stop sharing now” both end control instantly
- [ ] Removing the device on the site makes the Mac drop to “Not paired”
**Windows PC** — same checklist, plus:
- [ ] `npm install` creates `bin\input-helper.exe`; tray dot appears and turns green after pairing
- [ ] The Allow dialog appears on top even while another app is focused
- [ ] Pointer accuracy in all four corners at 100 % **and** at 150 % display scaling
- [ ] Ctrl+C/V in Notepad, Alt+Tab button, Search key opens Start, typing é / emoji via the phone keyboard
- [ ] Scroll direction in a browser and in File Explorer

If anything fails, the first things to check are the Accessibility permission and TURN (see SETUP.md).
