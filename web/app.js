(() => {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const show = (name) => ['login', 'dashboard', 'session'].forEach((v) => $('#view-' + v).classList.toggle('hidden', v !== name));
  const clamp01 = (n) => Math.max(0, Math.min(1, n));

  async function api(method, url, body) {
    const r = await fetch(url, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(data.error || r.statusText), { status: r.status });
    return data;
  }

  let me = null, ws = null, wsTimer = null, wsDelay = 1000, devices = [], S = null, pairTimer = null;
  const video = $('#screen');

  // ---------------------------------------------------------------- auth + dashboard
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#login-error').textContent = '';
    try {
      await api('POST', '/api/login', { password: $('#login-pass').value });
      $('#login-pass').value = '';
      await boot();
    } catch (err) { $('#login-error').textContent = err.message; }
  });
  $('#btn-logout').addEventListener('click', async () => {
    try { await api('POST', '/api/logout'); } catch { /* ignore */ }
    toLogin();
  });
  function toLogin() {
    me = null; clearTimeout(wsTimer);
    if (ws) { const w = ws; ws = null; w.close(); }
    show('login');
  }
  async function boot() {
    try { me = (await api('GET', '/api/me')).user; } catch { return show('login'); }
    show('dashboard');
    connectWs();
  }

  // Devices report their OS once online ('darwin' or 'win32'); offline devices have platform null.
  const kindOf = (d) => (d.platform === 'win32' ? 'PC' : d.platform === 'darwin' ? 'Mac' : 'computer');
  const kind = () => (S && S.kind) || 'computer';

  function setChip(el, text, cls) { el.textContent = text; el.className = 'chip' + (cls ? ' ' + cls : ''); }

  function renderDevices() {
    const ul = $('#device-list'); ul.textContent = '';
    $('#no-devices').classList.toggle('hidden', devices.length > 0);
    for (const d of devices) {
      const li = document.createElement('li'); li.className = 'dev';
      const dot = document.createElement('span'); dot.className = 'dot' + (d.online ? ' on' : '');
      const info = document.createElement('div'); info.className = 'info';
      const name = document.createElement('div'); name.className = 'name'; name.textContent = d.name;
      const sub = document.createElement('div'); sub.className = 'sub';
      let status = d.online ? (d.busy ? 'In use' : 'Online') : 'Offline — start the MacLink app on that computer';
      if (d.online && d.platform !== 'win32' && d.permissions && !(d.permissions.screen && d.permissions.accessibility)) status += ' · needs macOS permissions (Screen Recording / Accessibility)';
      sub.textContent = status;
      info.append(name, sub);
      const connect = document.createElement('button'); connect.className = 'btn primary'; connect.textContent = d.online ? 'Connect to ' + kindOf(d) : 'Connect';
      connect.disabled = !d.online || d.busy; connect.addEventListener('click', () => startSession(d));
      const remove = document.createElement('button'); remove.className = 'btn ghost'; remove.textContent = 'Remove';
      remove.addEventListener('click', async () => {
        if (!confirm(`Remove "${d.name}"? It will need to be paired again.`)) return;
        try { await api('DELETE', '/api/devices/' + d.id); } catch (e) { $('#dash-error').textContent = e.message; }
      });
      li.append(dot, info, connect, remove); ul.append(li);
    }
  }

  $('#pair-addr').textContent = window.MACLINK_ADDRESS || location.origin;
  if ($('#btn-pair')) $('#btn-pair').addEventListener('click', async () => {
    try {
      const { code, expiresAt } = await api('POST', '/api/pairing-code');
      $('#pair-code').textContent = code; $('#pair-box').classList.remove('hidden');
      clearInterval(pairTimer);
      const tick = () => {
        const left = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
        $('#pair-timer').textContent = left ? `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : 'Expired — generate a new code';
        if (!left) clearInterval(pairTimer);
      };
      tick(); pairTimer = setInterval(tick, 1000);
    } catch (e) { $('#dash-error').textContent = e.message; }
  });

  // ---------------------------------------------------------------- signaling socket
  function connectWs() {
    if (!me) return;
    const w = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/viewer`);
    ws = w;
    w.onopen = () => { wsDelay = 1000; setChip($('#ws-state'), 'Live', 'ok'); if (S && S.wantReconnect && !S.sid) requestSession(); };
    w.onmessage = (e) => { let m; try { m = JSON.parse(e.data); } catch { return; } onMsg(m); };
    w.onclose = () => {
      if (ws !== w) return;
      ws = null; setChip($('#ws-state'), 'Reconnecting…', 'warn');
      api('GET', '/api/me').then(() => { if (me) { wsTimer = setTimeout(connectWs, wsDelay); wsDelay = Math.min(wsDelay * 2, 15000); } }, (e) => { if (e.status === 401) toLogin(); else if (me) wsTimer = setTimeout(connectWs, wsDelay); });
    };
  }
  const wsSend = (o) => { if (ws && ws.readyState === 1) { ws.send(JSON.stringify(o)); return true; } return false; };

  function onMsg(m) {
    switch (m.type) {
      case 'devices':
        devices = m.devices; renderDevices(); break;
      case 'session-pending':
        if (S) { S.sid = m.sid; clearTimeout(S.retryTimer); overlay(`Waiting for you to approve on your ${kind()}…`); } break;
      case 'session-accepted':
        if (S && S.sid === m.sid) { clearTimeout(S.retryTimer); startPeer(m.iceServers); } break;
      case 'session-denied':
        if (S) endSessionUi(({ denied: `The request was denied on the ${kind()}.`, timeout: `Nobody approved the request on the ${kind()} in time.`, permissions: 'The Mac app is missing macOS permissions (Screen Recording / Accessibility).', busy: `The ${kind()} is already in a session.` })[m.reason] || 'Connection was refused.'); break;
      case 'session-error':
        if (!S) break;
        if (S.wantReconnect) retryLater(); else endSessionUi(m.code === 'offline' ? `That ${kind()} is offline.` : `That ${kind()} is busy.`); break;
      case 'signal':
        if (S && S.sid === m.sid) handleSignal(m.data); break;
      case 'session-ended':
        if (S && S.sid === m.sid) { S.sid = null; beginReconnect('Session ended (' + m.reason + ')', false); } break;
    }
  }

  // ---------------------------------------------------------------- session lifecycle
  function overlay(text, spin = true) { $('#overlay').classList.remove('gone'); $('#overlay-text').textContent = text; document.querySelector('.spinner').classList.toggle('hidden', !spin); }
  function startSession(d) {
    S = { deviceId: d.id, name: d.name, kind: kindOf(d), win: d.platform === 'win32', sid: null, pc: null, dc: null, connected: false, userEnded: false, wantReconnect: false, retries: 0, prevBytes: 0, prevT: 0 };
    $('#sess-name').textContent = d.name; $('#sess-res').textContent = '—'; setQuality(0, '—');
    setChip($('#sess-status'), 'Connecting…'); $('#sess-dot').className = 'dot';
    applyPlatform(S.win);
    show('session'); overlay(`Contacting your ${kind()}…`); showBar();
    requestSession();
  }
  // Mac targets: Ctrl→⌘ remap and ⌘ shortcut buttons. Windows targets: Ctrl stays Ctrl, buttons become Ctrl+C / Alt+Tab.
  let macCtrlPref = null;
  function applyPlatform(win) {
    const ctrl = $('#opt-ctrl');
    if (win) { if (macCtrlPref === null) macCtrlPref = ctrl.checked; ctrl.checked = false; }
    else if (macCtrlPref !== null) { ctrl.checked = macCtrlPref; macCtrlPref = null; }
    ctrl.closest('label').classList.toggle('hidden', win);
    document.querySelectorAll('[data-key][data-mod="8"]').forEach((b) => {
      if (!b.dataset.macLabel) b.dataset.macLabel = b.textContent;
      b.textContent = win ? (b.dataset.key === 'Tab' ? 'Alt+Tab' : 'Ctrl+' + b.dataset.key.slice(-1)) : b.dataset.macLabel;
    });
  }
  function requestSession() { if (S && !wsSend({ type: 'request', deviceId: S.deviceId }) && !S.wantReconnect) endSessionUi('Not connected to the server.'); }
  function retryLater() {
    if (!S) return;
    clearTimeout(S.retryTimer);
    S.retryTimer = setTimeout(() => {
      if (!S || S.userEnded) return;
      if (++S.retries > 40) return endSessionUi(`Could not reconnect to your ${kind()}.`);
      requestSession();
    }, 3000);
  }
  function beginReconnect(why, tellServer = true) {
    if (!S || S.userEnded) return;
    if (tellServer && S.sid) wsSend({ type: 'end', sid: S.sid });
    closePeer(); S.sid = null; S.wantReconnect = true;
    setChip($('#sess-status'), 'Reconnecting…', 'warn'); $('#sess-dot').className = 'dot';
    overlay(why + ' — reconnecting…'); retryLater();
  }
  function closePeer() {
    if (!S) return;
    clearInterval(S.statsTimer); clearTimeout(S.discTimer);
    if (S.dc) { try { S.dc.close(); } catch { /* ignore */ } }
    if (S.pc) { try { S.pc.close(); } catch { /* ignore */ } }
    S.pc = S.dc = null; S.connected = false; video.srcObject = null;
  }
  function endSessionUi(message) {
    if (S) { S.userEnded = true; clearTimeout(S.retryTimer); if (S.sid) wsSend({ type: 'end', sid: S.sid }); closePeer(); }
    S = null;
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    show('dashboard'); $('#dash-error').textContent = message || '';
  }
  $('#btn-disc').addEventListener('click', () => endSessionUi(''));

  function startPeer(iceServers) {
    const s = S; if (!s) return;
    closePeer();
    const pc = new RTCPeerConnection({ iceServers });
    s.pc = pc; s.chain = Promise.resolve(); s.wantReconnect = false; s.retries = 0;
    pc.ontrack = (e) => { video.srcObject = e.streams[0]; video.play().catch(() => {}); };
    pc.ondatachannel = (e) => {
      s.dc = e.channel;
      e.channel.onopen = () => { s.connected = true; overlay(''); $('#overlay').classList.add('gone'); setChip($('#sess-status'), 'Connected', 'ok'); $('#sess-dot').className = 'dot on'; sendQuality(); startStats(); };
      e.channel.onclose = () => { if (S === s && s.pc === pc && s.connected) beginReconnect('Connection closed'); };
    };
    pc.onicecandidate = (e) => { if (e.candidate && s.sid) wsSend({ type: 'signal', sid: s.sid, data: { candidate: e.candidate } }); };
    pc.onconnectionstatechange = () => {
      if (S !== s || s.pc !== pc) return;
      clearTimeout(s.discTimer);
      if (pc.connectionState === 'failed') beginReconnect('Connection failed');
      else if (pc.connectionState === 'disconnected') s.discTimer = setTimeout(() => { if (S === s && s.pc === pc && pc.connectionState === 'disconnected') beginReconnect('Network interrupted'); }, 6000);
    };
  }
  function handleSignal(data) {
    const s = S; if (!s || !s.pc || !data) return;
    const pc = s.pc;
    s.chain = s.chain.then(async () => {
      if (data.sdp) {
        await pc.setRemoteDescription(data.sdp);
        if (data.sdp.type === 'offer') {
          await pc.setLocalDescription(await pc.createAnswer());
          wsSend({ type: 'signal', sid: s.sid, data: { sdp: { type: pc.localDescription.type, sdp: pc.localDescription.sdp } } });
        }
      } else if (data.candidate) await pc.addIceCandidate(data.candidate);
    }).catch((e) => console.warn('signal error', e));
  }

  // ---------------------------------------------------------------- stats / quality indicator
  function setQuality(level, text, title) { const q = document.querySelector('.quality'); q.dataset.level = level; $('#sess-q').textContent = text; q.title = title || 'Connection quality'; }
  function startStats() {
    const s = S; clearInterval(s.statsTimer);
    s.statsTimer = setInterval(async () => {
      if (S !== s || !s.pc) return;
      let rtt = null, fps = null, lost = 0, recv = 0, bytes = 0;
      (await s.pc.getStats()).forEach((r) => {
        if (r.type === 'candidate-pair' && r.nominated && r.state === 'succeeded' && r.currentRoundTripTime != null) rtt = r.currentRoundTripTime * 1000;
        if (r.type === 'inbound-rtp' && r.kind === 'video') { fps = r.framesPerSecond; lost = r.packetsLost; recv = r.packetsReceived; bytes = r.bytesReceived; }
      });
      const now = performance.now();
      const kbps = s.prevT ? Math.round(((bytes - s.prevBytes) * 8) / (now - s.prevT)) : 0;
      const dLost = lost - (s.prevLost || 0), dRecv = recv - (s.prevRecv || 0);
      const loss = dRecv + dLost > 0 ? (dLost / (dRecv + dLost)) * 100 : 0;
      s.prevBytes = bytes; s.prevT = now; s.prevLost = lost; s.prevRecv = recv;
      let level = 1;
      if (rtt == null) level = 0; else if (rtt < 80 && loss < 1 && (fps || 0) >= 20) level = 4; else if (rtt < 150 && loss < 3 && (fps || 0) >= 12) level = 3; else if (rtt < 300) level = 2;
      setQuality(level, rtt == null ? '—' : `${Math.round(rtt)} ms`, `RTT ${rtt == null ? '?' : Math.round(rtt)} ms · ${Math.round(fps || 0)} fps · ${kbps} kbps · loss ${loss.toFixed(1)}%`);
    }, 2000);
  }
  video.addEventListener('resize', () => { if (video.videoWidth) $('#sess-res').textContent = `${video.videoWidth}×${video.videoHeight}`; });
  video.addEventListener('loadedmetadata', () => video.dispatchEvent(new Event('resize')));

  // ---------------------------------------------------------------- input -> data channel
  const active = () => !!(S && S.connected && S.dc && S.dc.readyState === 'open');
  const send = (o) => { if (active() && S.dc.bufferedAmount < 262144) S.dc.send(JSON.stringify(o)); };
  const sendQuality = () => send({ t: 'quality', p: $('#opt-quality').value });
  $('#opt-quality').addEventListener('change', (e) => { sendQuality(); e.target.blur(); });
  $('#opt-ctrl').addEventListener('change', (e) => e.target.blur());
  $('#opt-flip').addEventListener('change', (e) => e.target.blur());

  function norm(e) {
    const r = video.getBoundingClientRect(), vw = video.videoWidth, vh = video.videoHeight;
    if (!vw || !vh) return null;
    const sc = Math.min(r.width / vw, r.height / vh), w = vw * sc, h = vh * sc;
    return { x: clamp01((e.clientX - (r.left + (r.width - w) / 2)) / w), y: clamp01((e.clientY - (r.top + (r.height - h) / 2)) / h) };
  }
  function inside(e) {
    const r = video.getBoundingClientRect(), sc = Math.min(r.width / video.videoWidth, r.height / video.videoHeight);
    return Math.abs(e.clientX - r.left - r.width / 2) <= video.videoWidth * sc / 2 && Math.abs(e.clientY - r.top - r.height / 2) <= video.videoHeight * sc / 2;
  }
  const sess = $('#view-session'), bar = $('#toolbar');
  const onBar = (e) => bar.contains(e.target);
  let pendingMove = null;
  sess.addEventListener('mousemove', (e) => {
    showBarIfTop(e);
    if (!active() || onBar(e)) return;
    const p = norm(e); if (!p) return;
    if (!pendingMove) requestAnimationFrame(() => { if (pendingMove) send({ t: 'mm', ...pendingMove }); pendingMove = null; });
    pendingMove = p;
  });
  sess.addEventListener('mousedown', (e) => { if (!active() || onBar(e)) return; e.preventDefault(); if (document.activeElement) document.activeElement.blur(); const p = norm(e); if (p && inside(e)) send({ t: 'md', ...p, b: e.button, n: Math.min(3, e.detail || 1) }); });
  window.addEventListener('mouseup', (e) => { if (!active() || onBar(e)) return; const p = norm(e); if (p) send({ t: 'mu', ...p, b: e.button, n: Math.min(3, e.detail || 1) }); });
  sess.addEventListener('contextmenu', (e) => { if (!onBar(e)) e.preventDefault(); });
  sess.addEventListener('wheel', (e) => {
    if (!active() || onBar(e)) return;
    e.preventDefault();
    const k = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? window.innerHeight : 1, f = $('#opt-flip').checked ? -1 : 1;
    send({ t: 'wh', dx: e.deltaX * k * f, dy: e.deltaY * k * f });
  }, { passive: false });

  // touch: tap = click, double tap = double-click, hold = right-click, move = drag, two fingers = scroll
  const stage = $('#stage');
  let T = null, lastTap = { time: 0, x: 0, y: 0, n: 0 };
  const btn = (t, p, b, n = 1) => send({ t, ...p, b, n });
  const mid = (l) => ({ clientX: (l[0].clientX + l[1].clientX) / 2, clientY: (l[0].clientY + l[1].clientY) / 2 });
  function stopTouch() { if (!T) return; clearTimeout(T.hold); if (T.drag) btn('mu', T.last, 0); T = null; }
  stage.addEventListener('touchstart', (e) => {
    e.preventDefault(); showBar();
    if (!active()) return;
    if (e.touches.length > 1) { stopTouch(); T = { two: mid(e.touches) }; return; }
    const f = e.touches[0], p = norm(f); if (!p || !inside(f)) return;
    T = { p, last: p, x: f.clientX, y: f.clientY };
    T.hold = setTimeout(() => { btn('md', p, 2); btn('mu', p, 2); T.done = true; }, 550);
  }, { passive: false });
  stage.addEventListener('touchmove', (e) => {
    e.preventDefault(); if (!T) return;
    if (T.two) { if (e.touches.length < 2) return; const m = mid(e.touches); send({ t: 'wh', dx: (T.two.clientX - m.clientX) * 2, dy: (T.two.clientY - m.clientY) * 2 }); T.two = m; return; }
    const f = e.touches[0];
    if (T.done || (!T.drag && Math.hypot(f.clientX - T.x, f.clientY - T.y) < 10)) return;
    if (!T.drag) { clearTimeout(T.hold); T.drag = true; btn('md', T.p, 0); }
    T.last = norm(f); send({ t: 'mm', ...T.last });
  }, { passive: false });
  stage.addEventListener('touchend', (e) => {
    e.preventDefault(); if (!T) return;
    if (!T.two && !T.drag && !T.done) {
      const now = Date.now(), again = now - lastTap.time < 400 && Math.hypot(T.x - lastTap.x, T.y - lastTap.y) < 30;
      const n = again ? Math.min(3, lastTap.n + 1) : 1, p = again ? lastTap.p : T.p;
      btn('md', p, 0, n); btn('mu', p, 0, n); lastTap = { time: now, x: T.x, y: T.y, n, p };
    }
    stopTouch();
  }, { passive: false });
  stage.addEventListener('touchcancel', stopTouch);

  // phone keyboard + shortcut buttons
  const kb = $('#kb');
  const tap = (c, f = 0) => {
    // ⌘ on a Mac; on Windows the same buttons use Ctrl (Alt for the app switcher).
    const mod = S && S.win ? (c === 'Tab' ? 'AltLeft' : 'ControlLeft') : 'MetaLeft';
    if (f & 8) send({ t: 'kd', c: mod, f: 8 });
    send({ t: 'kd', c, f }); send({ t: 'ku', c, f });
    if (f & 8) send({ t: 'ku', c: mod, f: 0 });
  };
  const resetKb = () => { kb.value = ' '; };
  $('#btn-kb').addEventListener('click', () => { resetKb(); kb.focus(); });
  kb.addEventListener('input', (e) => {
    if (e.isComposing) return;
    if (kb.value.length < 1) tap('Backspace');
    else { const parts = kb.value.slice(1).split('\n'); parts.forEach((s, i) => { if (i) tap('Enter'); if (s) send({ t: 'text', s }); }); }
    resetKb();
  });
  kb.addEventListener('compositionend', () => { const s = kb.value.slice(1); if (s) send({ t: 'text', s }); resetKb(); });
  document.querySelectorAll('[data-key]').forEach((b) => {
    b.addEventListener('pointerdown', (e) => e.preventDefault()); // keeps the phone keyboard open
    b.addEventListener('click', () => tap(b.dataset.key, +b.dataset.mod || 0));
  });

  const keyMsg = (e, t) => {
    const ctrlCmd = $('#opt-ctrl').checked;
    let c = e.code;
    if (ctrlCmd && c === 'ControlLeft') c = 'MetaLeft'; else if (ctrlCmd && c === 'ControlRight') c = 'MetaRight';
    const f = (e.shiftKey ? 1 : 0) | (!ctrlCmd && e.ctrlKey ? 2 : 0) | (e.altKey ? 4 : 0) | (e.metaKey || (ctrlCmd && e.ctrlKey) ? 8 : 0);
    return { t, c, f };
  };
  window.addEventListener('keydown', (e) => { if (e.target === kb && (e.key.length === 1 || e.key === 'Unidentified' || e.key === 'Process' || e.key === 'Backspace' || e.key === 'Enter')) return; if (!active() || e.isComposing) return; e.preventDefault(); send(keyMsg(e, 'kd')); }, true);
  window.addEventListener('keyup', (e) => { if (e.target === kb && (e.key.length === 1 || e.key === 'Unidentified' || e.key === 'Process' || e.key === 'Backspace' || e.key === 'Enter')) return; if (!active()) return; e.preventDefault(); send(keyMsg(e, 'ku')); }, true);
  window.addEventListener('blur', () => send({ t: 'reset' }));

  // ---------------------------------------------------------------- fullscreen + toolbar autohide
  let barTimer = null;
  function showBar() { bar.classList.remove('hide'); clearTimeout(barTimer); barTimer = setTimeout(() => { if (active()) bar.classList.add('hide'); }, 3000); }
  function showBarIfTop(e) { if (e.clientY < 12 || onBar(e)) showBar(); }
  $('#hotzone').addEventListener('mouseenter', showBar);
  $('#btn-full').addEventListener('click', async (e) => {
    e.target.blur();
    if (document.fullscreenElement) return document.exitFullscreen();
    await sess.requestFullscreen().catch(() => {});
    if (navigator.keyboard && navigator.keyboard.lock) navigator.keyboard.lock().catch(() => {}); // lets Ctrl/Alt/Search shortcuts reach the remote computer
  });
  document.addEventListener('fullscreenchange', () => {
    $('#btn-full').textContent = document.fullscreenElement ? 'Exit fullscreen' : 'Fullscreen';
    if (!document.fullscreenElement && navigator.keyboard && navigator.keyboard.unlock) navigator.keyboard.unlock();
    showBar();
  });
  window.addEventListener('beforeunload', () => { if (S && S.sid) wsSend({ type: 'end', sid: S.sid }); });

  boot();
})();
