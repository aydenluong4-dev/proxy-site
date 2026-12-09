'use strict';
const { contextBridge, ipcRenderer } = require('electron');
const on = (ch, cb) => ipcRenderer.on(ch, (_e, ...a) => cb(...a));
contextBridge.exposeInMainWorld('agent', {
  platform: process.platform,
  onStart: (cb) => on('start', cb),
  onStop: (cb) => on('stop', cb),
  onSignal: (cb) => on('signal', cb),
  sendSignal: (sid, data) => ipcRenderer.send('signal-out', sid, data),
  sendInput: (msg) => ipcRenderer.send('input', msg),
  peerState: (state) => ipcRenderer.send('peer-state', state),
  pair: (serverUrl, code, name) => ipcRenderer.invoke('pair:submit', { serverUrl, code, name }),
});
