'use strict';
// KeyboardEvent.code -> macOS virtual key code (ANSI layout)
const KEYCODES_MAC = {
  KeyA: 0, KeyS: 1, KeyD: 2, KeyF: 3, KeyH: 4, KeyG: 5, KeyZ: 6, KeyX: 7, KeyC: 8, KeyV: 9, IntlBackslash: 10, KeyB: 11,
  KeyQ: 12, KeyW: 13, KeyE: 14, KeyR: 15, KeyY: 16, KeyT: 17, Digit1: 18, Digit2: 19, Digit3: 20, Digit4: 21, Digit6: 22,
  Digit5: 23, Equal: 24, Digit9: 25, Digit7: 26, Minus: 27, Digit8: 28, Digit0: 29, BracketRight: 30, KeyO: 31, KeyU: 32,
  BracketLeft: 33, KeyI: 34, KeyP: 35, Enter: 36, KeyL: 37, KeyJ: 38, Quote: 39, KeyK: 40, Semicolon: 41, Backslash: 42,
  Comma: 43, Slash: 44, KeyN: 45, KeyM: 46, Period: 47, Tab: 48, Space: 49, Backquote: 50, Backspace: 51, Escape: 53,
  MetaRight: 54, MetaLeft: 55, ShiftLeft: 56, CapsLock: 57, AltLeft: 58, ControlLeft: 59, ShiftRight: 60, AltRight: 61, ControlRight: 62,
  NumpadDecimal: 65, NumpadMultiply: 67, NumpadAdd: 69, NumpadDivide: 75, NumpadEnter: 76, NumpadSubtract: 78, NumpadEqual: 81,
  Numpad0: 82, Numpad1: 83, Numpad2: 84, Numpad3: 85, Numpad4: 86, Numpad5: 87, Numpad6: 88, Numpad7: 89, Numpad8: 91, Numpad9: 92,
  F5: 96, F6: 97, F7: 98, F3: 99, F8: 100, F9: 101, F11: 103, F10: 109, F12: 111, F4: 118, F2: 120, F1: 122,
  Home: 115, PageUp: 116, Delete: 117, End: 119, PageDown: 121, ArrowLeft: 123, ArrowRight: 124, ArrowDown: 125, ArrowUp: 126,
};

// KeyboardEvent.code -> Windows virtual-key code (US layout).
// 0x100 marks "extended" keys (arrows, nav cluster, right Ctrl/Alt, Win keys, numpad / and Enter);
// the Windows helper turns that bit into KEYEVENTF_EXTENDEDKEY.
const EXT = 0x100;
const KEYCODES_WIN = {
  Backspace: 0x08, Tab: 0x09, Enter: 0x0D, Pause: 0x13, CapsLock: 0x14, Escape: 0x1B, Space: 0x20,
  PageUp: EXT | 0x21, PageDown: EXT | 0x22, End: EXT | 0x23, Home: EXT | 0x24,
  ArrowLeft: EXT | 0x25, ArrowUp: EXT | 0x26, ArrowRight: EXT | 0x27, ArrowDown: EXT | 0x28,
  PrintScreen: EXT | 0x2C, Insert: EXT | 0x2D, Delete: EXT | 0x2E,
  MetaLeft: EXT | 0x5B, MetaRight: EXT | 0x5C, ContextMenu: EXT | 0x5D,
  NumpadMultiply: 0x6A, NumpadAdd: 0x6B, NumpadSubtract: 0x6D, NumpadDecimal: 0x6E, NumpadDivide: EXT | 0x6F, NumpadEnter: EXT | 0x0D,
  NumLock: EXT | 0x90, ScrollLock: 0x91,
  ShiftLeft: 0xA0, ShiftRight: 0xA1, ControlLeft: 0xA2, ControlRight: EXT | 0xA3, AltLeft: 0xA4, AltRight: EXT | 0xA5,
  Semicolon: 0xBA, Equal: 0xBB, Comma: 0xBC, Minus: 0xBD, Period: 0xBE, Slash: 0xBF, Backquote: 0xC0,
  BracketLeft: 0xDB, Backslash: 0xDC, BracketRight: 0xDD, Quote: 0xDE, IntlBackslash: 0xE2,
};
for (let i = 0; i < 26; i++) KEYCODES_WIN['Key' + String.fromCharCode(65 + i)] = 0x41 + i;
for (let i = 0; i < 10; i++) { KEYCODES_WIN['Digit' + i] = 0x30 + i; KEYCODES_WIN['Numpad' + i] = 0x60 + i; }
for (let i = 1; i <= 12; i++) KEYCODES_WIN['F' + i] = 0x6F + i;

const keycodesFor = (platform) => (platform === 'win32' ? KEYCODES_WIN : KEYCODES_MAC);
const KEYCODES = keycodesFor(process.platform);
module.exports = { KEYCODES, KEYCODES_MAC, KEYCODES_WIN, keycodesFor };
