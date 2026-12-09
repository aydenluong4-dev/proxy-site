# Security model

| Requirement | How it is done |
|---|---|
| Auth before connecting | Login required for every API call and the viewer WebSocket. Password stored as scrypt hash in an env var; session is an HMAC-signed, `HttpOnly; Secure; SameSite=Strict` cookie (12 h), revoked on sign-out |
| No secrets in frontend | `/web` contains no keys or passwords; secrets live only in server env vars |
| Brute force | 5 failed logins/IP and 30 global per 15 min → 429. Pairing and device-auth failures are rate-limited per IP |
| One-time pairing | 8-char code (32-symbol alphabet), 10-minute expiry, consumed on first success, one active code at a time |
| Only authorized devices | After pairing a Mac/PC gets a random 256-bit device token. Only its SHA-256 is stored on the server; the device keeps it encrypted with Electron safeStorage (macOS Keychain; Windows DPAPI, tied to your Windows account) |
| Encrypted comms | HTTPS/WSS to the server (Render TLS, HSTS, http→https redirect). Screen + input use WebRTC (DTLS-SRTP), peer-to-peer; the server never sees them |
| No exposed Mac ports | The agent only makes outbound connections |
| Explicit consent on the Mac/PC | Each session needs a click on **Allow** in a native dialog (default button is Deny). Reconnects by the same viewer within 2 minutes skip the prompt. On Windows the dialog is forced on top of other windows |
| Immediate disconnect | Website **Disconnect**, closing the tab, or Mac menu **Stop sharing now** — all end capture and release held keys/buttons |
| macOS permissions | Uses the official Screen Recording and Accessibility permissions; sessions are refused if either is missing. Windows has no equivalent gate, so the Allow dialog is the only per-session control there |
| Web hardening | Strict CSP (`script-src 'self'`), no inline scripts, Origin check on state-changing requests and WebSocket upgrades, path-traversal-safe static serving, small request/message size limits |
| Input validation | The agent validates every input message (known key codes for that OS, clamped coordinates, whitelisted types) before it reaches the OS. The Windows helper also rejects malformed JSON and out-of-range codes |

## Honest limitations
* Anyone who learns your login **and** is able to click “Allow” on your unlocked Mac/PC can control it. Keep a strong passphrase; treat the Allow dialog seriously.
* Rate limits and revoked-session lists are in memory (reset on restart). Behind Render, the client IP is taken from the last `X-Forwarded-For` entry.
* Single owner account; no audit log or 2FA yet.
* Free public STUN reveals your IPs to that STUN operator; TURN (if you set one up) relays only encrypted media.
* This is a v0.1 not security-audited by a third party. Do not use it to expose machines holding data you cannot afford to lose.
