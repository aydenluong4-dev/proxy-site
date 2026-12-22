// WebSocket client for the fast proxy engine.
// Scramjet 2.0.0-alpha's built-in WebSocket (epoxy's) sends the first message and silently drops the rest,
// so sites that talk over WebSockets (Discord, chats, live updates) broke. This speaks the WebSocket
// protocol (RFC 6455) itself over epoxy's raw TCP/TLS streams, which work fine.
// Registered as globalThis[Symbol.for("sj.ws.open")](epoxy, url, protocols, headers, handlers)
// handlers: { open(protocol), message(string | ArrayBuffer), close(code, reason, wasClean), error() }
// returns { send(data) -> Promise, close(code, reason) -> Promise }
(function () {
  var KEY = Symbol.for("sj.ws.open");
  if (globalThis[KEY]) return;
  var enc = new TextEncoder();

  function concat(a, b) {
    if (!a.length) return b;
    var out = new Uint8Array(a.length + b.length); out.set(a, 0); out.set(b, a.length); return out;
  }
  function b64(bytes) { var s = ""; for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); }
  function toBytes(data) {
    if (typeof data === "string") return { op: 1, bytes: enc.encode(data) };
    if (data instanceof ArrayBuffer) return { op: 2, bytes: new Uint8Array(data) };
    if (ArrayBuffer.isView(data)) return { op: 2, bytes: new Uint8Array(data.buffer, data.byteOffset, data.byteLength) };
    return { op: 1, bytes: enc.encode(String(data)) };
  }
  function frame(op, payload) {                       // client frames are always masked
    var len = payload.length, head = len < 126 ? 2 : len < 65536 ? 4 : 10;
    var out = new Uint8Array(head + 4 + len);
    out[0] = 0x80 | op;
    if (len < 126) out[1] = 0x80 | len;
    else if (len < 65536) { out[1] = 0x80 | 126; out[2] = len >> 8; out[3] = len & 255; }
    else { out[1] = 0x80 | 127; var dv = new DataView(out.buffer); dv.setUint32(2, Math.floor(len / 4294967296)); dv.setUint32(6, len >>> 0); }
    var mask = crypto.getRandomValues(new Uint8Array(4));
    out.set(mask, head);
    for (var i = 0; i < len; i++) out[head + 4 + i] = payload[i] ^ mask[i & 3];
    return out;
  }

  function open(epoxy, rawUrl, protocols, headers, h, base) {
    var u = new URL(rawUrl, base || undefined);
    if (u.protocol === "http:") u.protocol = "ws:";
    if (u.protocol === "https:") u.protocol = "wss:";
    var secure = u.protocol === "wss:";
    var port = u.port || (secure ? "443" : "80");
    var state = 0;                                    // 0 connecting, 1 open, 2 closing, 3 closed
    var writer = null, reader = null, ended = false;
    var closeSent = false, closeTimer = 0;

    function finish(code, reason, clean) {
      if (state === 3) return;
      state = 3; clearTimeout(closeTimer);
      try { writer && writer.close().catch(function () {}); } catch (e) {}
      try { reader && reader.cancel().catch(function () {}); } catch (e) {}
      try { h.close(code, reason, clean); } catch (e) {}
    }
    function fail() {
      if (state === 3) return;
      try { h.error(); } catch (e) {}
      finish(1006, "", false);
    }
    function write(bytes) { return writer ? writer.write(bytes).catch(fail) : Promise.resolve(); }
    function sendClose(code, reason) {
      if (closeSent) return Promise.resolve();
      closeSent = true;
      var r = enc.encode(reason || "").slice(0, 123), p = new Uint8Array(code ? 2 + r.length : 0);
      if (code) { p[0] = code >> 8; p[1] = code & 255; p.set(r, 2); }
      return write(frame(8, p));
    }

    (async function run() {
      var io = await epoxy[secure ? "connect_tls" : "connect_tcp"]((secure ? "wss://" : "tcp://") + u.hostname + ":" + port);
      writer = io.write.getWriter(); reader = io.read.getReader();
      var key = b64(crypto.getRandomValues(new Uint8Array(16)));
      var lines = ["GET " + (u.pathname || "/") + u.search + " HTTP/1.1", "Host: " + u.host, "Upgrade: websocket", "Connection: Upgrade",
        "Sec-WebSocket-Key: " + key, "Sec-WebSocket-Version: 13"];
      if (protocols && protocols.length) lines.push("Sec-WebSocket-Protocol: " + protocols.join(", "));
      for (var k in headers) if (headers[k] != null && !/^(host|upgrade|connection|sec-websocket-)/i.test(k)) lines.push(k + ": " + headers[k]);
      await writer.write(enc.encode(lines.join("\r\n") + "\r\n\r\n"));

      // handshake response
      var buf = new Uint8Array(0), headEnd = -1;
      while (headEnd < 0) {
        var c = await reader.read();
        if (c.done) throw new Error("closed during handshake");
        buf = concat(buf, c.value);
        for (var i = 3; i < buf.length; i++) if (buf[i - 3] === 13 && buf[i - 2] === 10 && buf[i - 1] === 13 && buf[i] === 10) { headEnd = i + 1; break; }
        if (headEnd < 0 && buf.length > 65536) throw new Error("handshake too large");
      }
      var head = new TextDecoder().decode(buf.subarray(0, headEnd)).split("\r\n");
      if (!/^HTTP\/1\.[01] 101/.test(head[0])) throw new Error("handshake refused: " + head[0]);
      var proto = "";
      for (var j = 1; j < head.length; j++) { var m = /^sec-websocket-protocol:\s*(.*)$/i.exec(head[j]); if (m) proto = m[1].trim(); }
      buf = buf.slice(headEnd);
      state = 1; h.open(proto);

      // frames
      var fragOp = 0, frags = [], fragLen = 0, dec = new TextDecoder("utf-8");
      while (true) {
        // parse every complete frame in the buffer
        while (true) {
          if (buf.length < 2) break;
          var b0 = buf[0], b1 = buf[1], fin = (b0 & 0x80) !== 0, op = b0 & 15, masked = (b1 & 0x80) !== 0, len = b1 & 127, off = 2;
          if (len === 126) { if (buf.length < 4) break; len = (buf[2] << 8) | buf[3]; off = 4; }
          else if (len === 127) { if (buf.length < 10) break; var dv = new DataView(buf.buffer, buf.byteOffset); len = dv.getUint32(2) * 4294967296 + dv.getUint32(6); off = 10; }
          var mk = null; if (masked) { if (buf.length < off + 4) break; mk = buf.subarray(off, off + 4); off += 4; }
          if (buf.length < off + len) break;
          var payload = buf.slice(off, off + len);
          if (mk) for (var x = 0; x < payload.length; x++) payload[x] ^= mk[x & 3];
          buf = buf.slice(off + len);

          if (op === 8) {                             // close
            var code = payload.length >= 2 ? (payload[0] << 8) | payload[1] : 1005;
            var reason = payload.length > 2 ? dec.decode(payload.subarray(2)) : "";
            if (!closeSent) { state = 2; await sendClose(code === 1005 ? 0 : code, ""); }
            finish(code, reason, true); return;
          } else if (op === 9) { write(frame(10, payload)); }      // ping -> pong
          else if (op === 10) { /* pong */ }
          else if (op === 0 || op === 1 || op === 2) {
            if (op !== 0) { fragOp = op; frags = []; fragLen = 0; }
            frags.push(payload); fragLen += payload.length;
            if (fin) {
              var all = new Uint8Array(fragLen), p = 0;
              for (var f = 0; f < frags.length; f++) { all.set(frags[f], p); p += frags[f].length; }
              frags = []; fragLen = 0;
              if (state === 1) h.message(fragOp === 1 ? dec.decode(all) : all.buffer);
            }
          }
        }
        var rd = await reader.read();
        if (rd.done) { ended = true; break; }
        buf = concat(buf, rd.value);
      }
      finish(closeSent ? 1000 : 1006, "", closeSent);
    })().catch(fail);

    return {
      send: function (data) {
        if (state !== 1) return Promise.resolve();
        var t = toBytes(data);
        return write(frame(t.op, t.bytes));
      },
      close: function (code, reason) {
        if (state >= 2) return Promise.resolve();
        if (state === 0) { finish(code || 1000, reason || "", false); return Promise.resolve(); }
        state = 2;
        closeTimer = setTimeout(function () { finish(code || 1000, reason || "", false); }, 3000);   // server didn't answer the close
        return sendClose(code || 1000, reason || "");
      }
    };
  }
  Object.defineProperty(globalThis, KEY, { value: open });
})();
