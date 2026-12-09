'use strict';
// Stand-in for the desktop agent, run inside a browser page: real WebRTC with an animated canvas instead of a screen.
const AGENT_PAGE_JS = () => {
  const A = (window.A = { inputs: [], log: [], creds: null, ws: null, pc: null, dc: null, sid: null, ended: null, revoked: false, autoAccept: true });
  const canvas = document.createElement('canvas'); canvas.width = 640; canvas.height = 360; const ctx = canvas.getContext('2d'); let n = 0;
  setInterval(() => { ctx.fillStyle = `hsl(${(n * 3) % 360},60%,40%)`; ctx.fillRect(0, 0, 640, 360); ctx.fillStyle = '#fff'; ctx.font = '40px sans-serif'; ctx.fillText('FAKE MAC ' + n++, 40, 180); }, 33);
  const stream = canvas.captureStream(30);
  A.closePeer = () => { try { A.dc && A.dc.close(); } catch (e) {} try { A.pc && A.pc.close(); } catch (e) {} A.pc = A.dc = null; };
  A.offer = async () => {
    A.closePeer(); const pc = (A.pc = new RTCPeerConnection({ iceServers: [] }));
    stream.getTracks().forEach((t) => pc.addTrack(t, stream));
    const dc = (A.dc = pc.createDataChannel('input')); dc.onmessage = (e) => A.inputs.push(JSON.parse(e.data));
    pc.onicecandidate = (e) => e.candidate && A.ws.send(JSON.stringify({ type: 'signal', sid: A.sid, data: { candidate: e.candidate } }));
    await pc.setLocalDescription(await pc.createOffer());
    A.ws.send(JSON.stringify({ type: 'signal', sid: A.sid, data: { sdp: { type: pc.localDescription.type, sdp: pc.localDescription.sdp } } }));
  };
  A.connect = (mode, code) => new Promise((resolve) => {
    const ws = (A.ws = new WebSocket(`ws://${location.host}/agent`));
    ws.onopen = () => ws.send(JSON.stringify(mode === 'pair' ? { type: 'pair', code, name: 'E2E Mac' } : { type: 'auth', deviceId: A.creds.deviceId, token: A.creds.token }));
    ws.onclose = () => resolve('closed');
    ws.onmessage = async (e) => {
      const m = JSON.parse(e.data); A.log.push(m.type);
      if (m.type === 'paired') { A.creds = { deviceId: m.deviceId, token: m.token }; resolve('paired'); }
      else if (m.type === 'ready') resolve('ready');
      else if (m.type === 'error') resolve('error:' + m.code);
      else if (m.type === 'revoked') A.revoked = true;
      else if (m.type === 'session-request') { A.sid = m.sid; A.requestedBy = m.viewer; if (A.autoAccept) { ws.send(JSON.stringify({ type: 'session-accept', sid: m.sid })); await A.offer(); } }
      else if (m.type === 'signal') { if (m.data.sdp) await A.pc.setRemoteDescription(m.data.sdp); else if (m.data.candidate) await A.pc.addIceCandidate(m.data.candidate); }
      else if (m.type === 'session-end') { A.ended = m.reason; A.closePeer(); }
    };
  });
};

module.exports = { AGENT_PAGE_JS };
