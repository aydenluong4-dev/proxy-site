# Setup

```
Chromebook (Chrome) ──HTTPS/WSS──►  Render (server)  ◄──WSS (outbound)── Mac / Windows agent
        ▲                                                                    │
        └───────────── WebRTC: screen video + mouse/keyboard (encrypted) ────┘
```

## 1. Create your login (once)
On any computer with Node 20.6+:
```
cd server && npm install
npm run hash-password
```
You are asked for your password twice (typing is hidden, so `$ ! "` etc. are safe). Copy the whole printed line (`scrypt.16384.8.1...`). That is your **password hash**; the password itself is never stored.

### Run locally (to test before deploying)
In `server/`, copy `.env.example` to `.env`, put your username and the hash in it (no quotes), then in that same Terminal window:
```
npm run check-login     # optional: confirms username/hash/password match, prints no secrets
npm run start:local     # starts on http://localhost:3000
```
If port 3000 is busy, find the old server with `lsof -i :3000` and stop it with `kill <PID>`.
Too many wrong tries blocks you for 15 minutes; restarting the server clears that.

## 2. Deploy to Render
1. Put this folder in a **private** GitHub repo.
2. Render → **New → Blueprint** → select the repo (uses `render.yaml`).
3. When prompted set `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH`. `SESSION_SECRET` is generated for you.
4. Open `https://<your-service>.onrender.com/healthz` — you should see `{"ok":true}`.

Notes
* **Free plan** instances sleep after idle; the first request after a sleep takes ~30–60 s. The Mac agent keeps retrying and reconnects on its own.
* **Pairings are stored in `DATA_DIR`.** Without a persistent disk (paid plan; set `DATA_DIR=/var/data`), a redeploy/restart wipes them and you must pair again.
* **TURN (recommended):** the default setup uses a public STUN server. It works on most home networks but not behind strict NAT/school/corporate firewalls. For those, run a TURN server (e.g. coturn, or a hosted TURN provider) and set `TURN_URL` (and `TURN_SECRET` for coturn `use-auth-secret`, or `TURN_USERNAME`/`TURN_CREDENTIAL`). Media stays end-to-end encrypted through TURN.

## 3. Install the Mac agent
Requirements: macOS 12+, Node.js 20+, Xcode Command Line Tools (`xcode-select --install`).
```
cd mac-agent
npm install        # downloads Electron and compiles the Swift input helper into bin/input-helper
npm start
```
A **MacLink** item appears in the menu bar (no Dock icon).
1. Grant the macOS prompts: **Screen Recording** and **Accessibility** (System Settings → Privacy & Security). When run with `npm start`, macOS lists the app as **Electron**. Quit and start MacLink again after granting.
2. On the website: **Generate pairing code**. In the Mac app: **Pair with website…**, enter the site address, the code and a name. The code works once and expires in 10 minutes.
3. Menu → **Launch at login** if you want it always available (most useful once you package the app, e.g. with `electron-builder`; packaging is not included here).

## 3b. Install the agent on a Windows PC
Requirements: Windows 10 or 11, Node.js 20+. Nothing else: the input helper is compiled with the C# compiler that ships with Windows (.NET Framework 4.8).

**Easiest:** open the `mac-agent` folder and double-click **`start-windows.cmd`**. The first time it installs everything (a minute or two); after that it just starts MacLink. You can close the black window once the tray dot appears.

Or by hand in PowerShell (use `npm.cmd` instead of `npm` if PowerShell says running scripts is disabled):
```
cd mac-agent
npm install        # downloads Electron and compiles helper\input-helper.cs into bin\input-helper.exe
npm start
```
A **MacLink** dot appears in the system tray (bottom-right; it may be hidden under the **^** arrow — drag it onto the taskbar to keep it visible). Grey = offline, green = online, red = someone is connected. Right-click it for the menu.
1. There are no permission prompts on Windows.
2. Pair exactly as on a Mac: website → **Generate pairing code**; tray → **Pair with website…**.
3. Tray → **Launch at login** works with `npm start` too (it registers Electron with this folder).

On the website the device shows **Connect to PC**. For Windows sessions the **Ctrl→⌘** toggle is hidden (Ctrl stays Ctrl), the toolbar buttons become **Ctrl+C / Ctrl+V / Ctrl+W / Alt+Tab**, and the Chromebook Search key acts as the Windows key.

**Windows limits** (by Windows' design, not bugs):
* Windows of programs running **as administrator** (Task Manager, installers, admin terminals) ignore remote mouse/keyboard unless MacLink itself runs as administrator.
* **UAC prompts, the lock screen and Ctrl+Alt+Del** are on Windows' secure desktop: they can't be seen or clicked remotely. Approve UAC prompts at the PC.
* Like the Mac app, it captures the primary display only.

## 4. Use it from the Chromebook
Open your Render URL in Chrome → sign in → **Connect to Mac**. On the Mac, click **Allow** in the dialog. Then:
* Fullscreen button: also enables Chrome *Keyboard Lock*, so shortcuts like Alt+Tab reach the Mac. Hold **Esc** to leave fullscreen.
* **Ctrl→⌘** (on by default): Chromebook Ctrl+C/V/T… act as ⌘C/V/T on the Mac. The Search/Launcher key also acts as ⌘.
* **Flip scroll** if scrolling goes the wrong way for your Mac's “natural scrolling” setting.
* **Quality**: Auto / High / Low bandwidth.
* **Disconnect** (or the Mac menu → **Stop sharing now**) ends the session immediately.

## Troubleshooting
| Symptom | Fix |
|---|---|
| “Invalid username or password” | Run `npm run check-login` in `server/`; if it says NO, make a new hash with `npm run hash-password` and update `.env` / Render, then restart |
| “Too many failed attempts” | Wait the time shown, or restart the server (limits are in memory) |
| Mac shows “Offline” | Check the site address; free Render instance may be waking up |
| Video OK but mouse/keys do nothing | **Mac:** Accessibility permission missing for the app; remove and re-add it, restart MacLink. If it still fails, also add `mac-agent/bin/input-helper` in Accessibility. **Windows:** check that `bin\input-helper.exe` exists (else run `npm run build-helper`); the window you're clicking may be running as administrator |
| Windows: `npm install` says it can't find csc.exe | Turn on “.NET Framework 4.8 Advanced Services” in *Turn Windows features on or off*, then `npm run build-helper` |
| Windows: the Allow dialog didn't appear | It may be behind other windows or blocked by Focus Assist; check the taskbar for a flashing MacLink entry |
| Windows: the pointer lands in the wrong place | Display scaling is handled, but report your scaling % and monitor setup — this path is untested on real hardware |
| Never connects (stuck “Contacting/Connecting”) | Likely NAT/firewall: configure TURN |
| Some shortcuts caught by ChromeOS | Use fullscreen (Keyboard Lock) |
| Typed characters wrong on non-US keyboards | Only the US/ANSI layout is mapped so far |

## Known limits (v0.1)
Primary display only · no clipboard sync · no audio · US keyboard layout · one owner account · one viewer per Mac at a time.
